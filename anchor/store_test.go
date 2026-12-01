package anchor

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

func (w *testNet) blocks(n int) {
	w.t.Helper()
	for range n {
		k := key(w.t, fmt.Sprintf("restart %d", len(w.log)))
		if res := w.block(w.grant(&k, uint64(len(w.log)+1))); !res.TxResults[0].IsOK() {
			w.t.Fatalf("block %d: %v", len(w.log), res.TxResults[0])
		}
	}
}

func (w *testNet) replayOn(a *App) {
	w.t.Helper()
	info, _ := a.Info(ctx, &abci.RequestInfo{})
	for h := info.LastBlockHeight + 1; h <= int64(len(w.log)); h++ {
		r := w.log[h-1]
		res, err := a.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: r.txs, Time: r.at, Height: h})
		if err != nil || string(res.AppHash) != string(r.hash) {
			w.t.Fatalf("replay of block %d: %v", h, err)
		}
		if _, err := a.Commit(ctx, &abci.RequestCommit{}); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *testNet) heights() []int64 {
	w.t.Helper()
	hs, err := w.app.store.Heights()
	if err != nil {
		w.t.Fatal(err)
	}
	return hs
}

func (w *testNet) snapshotFile(h int64) []byte {
	w.t.Helper()
	b, err := w.app.store.Read(h)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

func verifyFile(t testing.TB, w *testNet, b []byte, h int) *snapshot.Result {
	t.Helper()
	p := snapshot.DefaultParams()
	canon := w.app.snaps.genesis
	r := w.log[h-1]
	res, err := snapshot.Verify(b, &snapshot.Trust{OriginGenesis: sha256Of(canon), ChainID: []byte(w.chainName()), Height: uint64(h),
		Time: uint64(r.at.Unix()), AppHash: [32]byte(r.hash), HasAppHash: true}, &p)
	if err != nil {
		t.Fatalf("the snapshot at %d fails the client check: %v", h, err)
	}
	return res
}

func TestRestartFromSnapshot(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(5)
	a := newApp(t, w.dir, fold.Ed25519P256{})
	info, _ := a.Info(ctx, &abci.RequestInfo{})
	if info.LastBlockHeight != 4 || string(info.LastBlockAppHash) != string(w.log[3].hash) {
		t.Fatalf("info after restart: %v", info)
	}
	if d := a.nextBlock(time.Unix(int64(a.time), 0)); d != time.Millisecond {
		t.Fatalf("a start from a snapshot does not make the blocks a validator update there may need: paced %v", d)
	}
	if ks, ok := a.keysAt(uint64(a.height)); !ok || len(ks) == 0 || a.dueAt.Load() == 0 {
		t.Fatal("a start from a snapshot published no anchor keys or deadline before its first block")
	}
	if _, err := a.InitChain(ctx, w.initRequest()); err != ErrStarted {
		t.Fatalf("InitChain on a loaded chain: %v", err)
	}
	w.replayOn(a)
	w.app = a
	w.blocks(1)
	if fmt.Sprint(w.heights()) != "[4 6]" {
		t.Fatalf("snapshots after a restart: %v", w.heights())
	}
	verifyFile(t, w, w.snapshotFile(6), 6)
}

func TestRestartBeforeFirstSnapshot(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(1)
	a := newApp(t, w.dir, fold.Ed25519P256{})
	if info, _ := a.Info(ctx, &abci.RequestInfo{}); info.LastBlockHeight != 0 {
		t.Fatalf("info: %v", info)
	}
	if _, err := a.InitChain(ctx, w.initRequest()); err != nil {
		t.Fatal(err)
	}
	w.replayOn(a)
	w.app = a
	w.blocks(1)
	if fmt.Sprint(w.heights()) != "[1]" {
		t.Fatalf("snapshots: %v", w.heights())
	}
	verifyFile(t, w, w.snapshotFile(1), 1)
}

func TestSnapshotsKeptAndNothingPruned(t *testing.T) {
	w := newNet(t, 4)
	for _, c := range []struct {
		blocks int
		kept   string
	}{
		{1, "[]"},
		{1, "[2]"},
		{2, "[2 4]"},
		{1, "[2 4]"},
		{1, "[4 6]"},
		{2, "[6 8]"},
	} {
		w.blocks(c.blocks)
		if got := fmt.Sprint(w.heights()); got != c.kept {
			t.Fatalf("after %d blocks: %s", len(w.log), got)
		}
		if res, err := w.app.Commit(ctx, &abci.RequestCommit{}); err != nil || res.RetainHeight != 0 {
			t.Fatalf("retain after %d blocks: %v %v", len(w.log), res, err)
		}
	}
	for _, h := range w.heights() {
		verifyFile(t, w, w.snapshotFile(h), int(h))
	}
}

func TestSnapshotPolicy(t *testing.T) {
	for _, c := range []struct {
		name               string
		ops                int
		seconds, floor     uint64
		blocks, emptyAfter int
		want               string
	}{
		{"operations", 3, 1 << 30, 0, 7, 0, "[3 6]"},
		{"block time", 1 << 20, 25, 0, 6, 0, "[3 6]"},
		{"block time without operations", 1 << 20, 25, 0, 1, 5, "[3 6]"},
		{"floor holds operations back", 1, 1 << 30, 30, 7, 0, "[3 6]"},
		{"floor equal to the period", 1 << 20, 30, 30, 7, 0, "[3 6]"},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newNet(t, 4)
			w.app.cfg.SnapshotOps, w.app.cfg.SnapshotSeconds, w.app.cfg.SnapshotMinSeconds, w.app.cfg.SnapshotKeep = c.ops, c.seconds, c.floor, 8
			w.app.store.keep = 8
			w.blocks(c.blocks)
			for range c.emptyAfter {
				w.block()
			}
			if got := fmt.Sprint(w.heights()); got != c.want {
				t.Fatalf("snapshots: %s", got)
			}
		})
	}
}

func TestRefusedTxNotCarried(t *testing.T) {
	w := newNet(t, 4)
	w.app.cfg.SnapshotOps = 1 << 20
	k := key(t, "twice")
	tx := w.grant(&k, 1)
	w.block(tx)
	res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: [][]byte{tx, []byte("garbage")}, Time: time.Unix(int64(w.time+10), 0), Height: 2})
	if err != nil || res.TxResults[0].IsOK() || res.TxResults[1].IsOK() {
		t.Fatalf("results: %v %v", res, err)
	}
	if n := len(w.app.snaps.applied); n != 1 || !bytes.Equal(w.app.snaps.applied[0].Tx, tx) || w.app.snaps.ops != 1 {
		t.Fatalf("applied: %d %d", n, w.app.snaps.ops)
	}
}

func TestSnapshotAtAnchorSet(t *testing.T) {
	w := newNet(t, 4)
	w.app.cfg.SnapshotOps = 2
	w.blocks(1)
	res := w.block(w.anchorSet([]op.ValidatorKey{validatorOf(&w.anchors[3])}, nil, uint64(len(w.log)+1)))
	if !res.TxResults[0].IsOK() || len(res.ValidatorUpdates) != 1 {
		t.Fatalf("the anchor set: %v", res)
	}
	if fmt.Sprint(w.heights()) != "[2]" {
		t.Fatalf("snapshots: %v", w.heights())
	}
	r := verifyFile(t, w, w.snapshotFile(2), 2)
	if r.AnchorsPrev.Len() != 4 || len(r.State.Control().Anchors) != 3 {
		t.Fatalf("anchors before and after the block: %d %d", r.AnchorsPrev.Len(), len(r.State.Control().Anchors))
	}
	w.blocks(2)
	verifyFile(t, w, w.snapshotFile(4), 4)
}

func TestIncrementalSnapshotSameAsFromGenesis(t *testing.T) {
	steps := newNet(t, 4)
	steps.app.cfg.SnapshotKeep, steps.app.store.keep = 8, 8
	steps.blocks(3)
	steps.block(steps.anchorSet([]op.ValidatorKey{validatorOf(&steps.anchors[3])}, nil, uint64(len(steps.log)+1)))
	steps.blocks(4)
	again := newApp(t, steps.dir, fold.Ed25519P256{})
	once := newNet(t, 4)
	once.app.cfg.SnapshotOps = 1 << 20
	once.app.cfg.SnapshotSeconds = uint64(steps.log[7].at.Unix() - steps.log[3].at.Unix())
	once.app.cfg.SnapshotMinSeconds = 0
	once.replayOnLog(steps.log)
	if fmt.Sprint(steps.heights(), once.heights()) != "[2 4 6 8] [4 8]" {
		t.Fatalf("snapshots: %v %v", steps.heights(), once.heights())
	}
	for _, h := range []int64{4, 8} {
		if !bytes.Equal(steps.snapshotFile(h), once.snapshotFile(h)) {
			t.Fatalf("the snapshot at %d built in steps of two blocks differs from the one built in one step", h)
		}
	}
	if again.snaps.last != 8 || !bytes.Equal(again.snaps.file, once.snapshotFile(8)) {
		t.Fatalf("loaded: %d", again.snaps.last)
	}
}

func (w *testNet) replayOnLog(log []record) {
	w.t.Helper()
	w.log = log
	w.replayOn(w.app)
}

func TestSnapshotFailureKeepsTheChain(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(2)
	var got []error
	w.app.snaps.onResult = func(_ int64, _ time.Duration, err error) { got = append(got, err) }
	origin := w.app.snaps.origin
	w.app.snaps.origin[0] ^= 1
	w.blocks(2)
	if fmt.Sprint(w.heights()) != "[2]" || len(got) != 1 || !errors.Is(got[0], snapshot.ErrOrigin) {
		t.Fatalf("after a failed self-check: %v %v", w.heights(), got)
	}
	if len(w.app.snaps.applied) != 2 || w.app.snaps.ops != 0 {
		t.Fatalf("the operations since the last snapshot: %d, counted %d", len(w.app.snaps.applied), w.app.snaps.ops)
	}
	w.blocks(1)
	if len(got) != 1 {
		t.Fatalf("retried before the policy: %v", got)
	}
	w.app.snaps.origin = origin
	w.blocks(1)
	if fmt.Sprint(w.heights()) != "[2 6]" || len(got) != 2 || got[1] != nil || len(w.app.snaps.applied) != 0 {
		t.Fatalf("after the fix: %v %v", w.heights(), got)
	}
	verifyFile(t, w, w.snapshotFile(6), 6)
}

func TestSnapshotPanicRecovered(t *testing.T) {
	w := newNet(t, 4)
	var got []error
	w.app.snaps.onResult = func(_ int64, _ time.Duration, err error) { got = append(got, err) }
	w.blocks(1)
	k := key(t, "after the panic")
	res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: [][]byte{w.grant(&k, 2)}, Time: time.Unix(int64(w.time+10), 0), Height: 2})
	if err != nil || !res.TxResults[0].IsOK() {
		t.Fatal(res, err)
	}
	w.app.snaps.before = []state.Anchor{{Freshness: state.KID(1 << 30)}}
	if _, err := w.app.Commit(ctx, &abci.RequestCommit{}); err != nil {
		t.Fatalf("a panicking snapshot stops the chain: %v", err)
	}
	if len(got) != 1 || !errors.Is(got[0], ErrSnapshotPanic) || len(w.heights()) != 0 {
		t.Fatalf("after a panic: %v %v", got, w.heights())
	}
}

func TestDamagedSnapshotFallsBack(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(6)
	store := w.app.store
	good, err := os.ReadFile(store.path(4))
	if err != nil {
		t.Fatal(err)
	}
	own, err := os.ReadFile(store.path(6))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		damage func() error
	}{
		{"garbage", func() error { return os.WriteFile(store.path(6), []byte("garbage"), 0o600) }},
		{"truncated", func() error { return os.WriteFile(store.path(6), own[:len(own)/2], 0o600) }},
		{"wrong height", func() error { return os.WriteFile(store.path(6), good, 0o600) }},
		{"flipped byte at the end", func() error {
			b := bytes.Clone(own)
			b[len(b)-3] ^= 1
			return os.WriteFile(store.path(6), b, 0o600)
		}},
		{"flipped byte in the middle", func() error {
			b := bytes.Clone(own)
			b[len(b)/2] ^= 1
			return os.WriteFile(store.path(6), b, 0o600)
		}},
		{"a state-only file of the old format", func() error {
			return os.WriteFile(store.path(6), oldFormatFile(t, w.app.s), 0o600)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := c.damage(); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(store.dir, "x.snap.123.tmp"), []byte("left by a crash"), 0o600); err != nil {
				t.Fatal(err)
			}
			a := newApp(t, w.dir, fold.Ed25519P256{})
			if info, _ := a.Info(ctx, &abci.RequestInfo{}); info.LastBlockHeight != 4 || string(info.LastBlockAppHash) != string(w.log[3].hash) {
				t.Fatalf("info: %v", info)
			}
			if fmt.Sprint(skippedHeights(a)) != "[6]" || a.Skipped()[0].Err == nil {
				t.Fatalf("skipped: %v", a.Skipped())
			}
			if _, err := os.Stat(filepath.Join(store.dir, "x.snap.123.tmp")); !os.IsNotExist(err) {
				t.Fatalf("a crash leftover stays: %v", err)
			}
			w.replayOn(a)
			if b, err := os.ReadFile(store.path(6)); err != nil || !bytes.Equal(b, own) {
				t.Fatalf("the damaged snapshot was not written again: %v", err)
			}
		})
	}
}

func TestOldFormatFilesIgnoredAndRemoved(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(3)
	for _, h := range []int64{1, 3, 900} {
		if err := os.WriteFile(w.app.store.path(h), oldFormatFile(t, w.app.s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	a := newApp(t, w.dir, fold.Ed25519P256{})
	if info, _ := a.Info(ctx, &abci.RequestInfo{}); info.LastBlockHeight != 2 || fmt.Sprint(skippedHeights(a)) != "[900 3]" {
		t.Fatalf("loaded %d, skipped %v", info.LastBlockHeight, a.Skipped())
	}
	w.replayOn(a)
	w.app = a
	w.blocks(1)
	if fmt.Sprint(w.heights()) != "[2 4]" {
		t.Fatalf("files after the first snapshot: %v", w.heights())
	}
}

func skippedHeights(a *App) []int64 {
	var out []int64
	for _, s := range a.Skipped() {
		out = append(out, s.Height)
	}
	return out
}

func TestSnapshotPolicyNoOverflow(t *testing.T) {
	w := newNet(t, 4)
	w.app.cfg.SnapshotOps, w.app.cfg.SnapshotSeconds = 1<<20, math.MaxUint64
	w.blocks(3)
	if hs := w.heights(); len(hs) != 0 {
		t.Fatalf("snapshots: %v", hs)
	}
	w.app.cfg.SnapshotMinSeconds = math.MaxUint64
	w.app.cfg.SnapshotOps = 1
	w.blocks(2)
	if hs := w.heights(); len(hs) != 0 {
		t.Fatalf("snapshots under a floor that never passes: %v", hs)
	}
}

func TestKeepCountsFilesAfterRestart(t *testing.T) {
	w := newNet(t, 4)
	w.app.cfg.SnapshotKeep, w.app.store.keep = 3, 3
	w.blocks(6)
	cfg := w.app.cfg
	a, err := New(fold.Ed25519P256{}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.clock = w.app.clock
	w.replayOn(a)
	w.app = a
	w.blocks(2)
	if fmt.Sprint(w.heights()) != "[4 6 8]" {
		t.Fatalf("kept after a restart: %v", w.heights())
	}
}

func TestSnapshotAfterPanic(t *testing.T) {
	w := newNet(t, 4)
	var got []error
	w.app.snaps.onResult = func(_ int64, _ time.Duration, err error) { got = append(got, err) }
	w.blocks(1)
	k := key(t, "before the panic")
	w.time += 10
	tx, at := w.grant(&k, 2), time.Unix(int64(w.time), 0)
	res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: [][]byte{tx}, Time: at, Height: 2})
	if err != nil || !res.TxResults[0].IsOK() {
		t.Fatal(res, err)
	}
	w.log = append(w.log, record{[][]byte{tx}, at, res.AppHash})
	before := w.app.snaps.before
	w.app.snaps.before = []state.Anchor{{Freshness: state.KID(1 << 30)}}
	w.app.Commit(ctx, &abci.RequestCommit{})
	w.app.snaps.before = before
	w.blocks(2)
	if len(got) != 2 || got[1] != nil || fmt.Sprint(w.heights()) != "[4]" {
		t.Fatalf("after a panic: %v %v", got, w.heights())
	}
	verifyFile(t, w, w.snapshotFile(4), 4)
}

func TestNonCanonicalGenesisSkipped(t *testing.T) {
	w := newNet(t, 4)
	w.app.snaps.genesis = append(bytes.Clone(w.app.snaps.genesis), ' ')
	w.app.snaps.origin = sha256.Sum256(w.app.snaps.genesis)
	w.blocks(2)
	if fmt.Sprint(w.heights()) != "[2]" {
		t.Fatalf("snapshots: %v", w.heights())
	}
	a := newApp(t, w.dir, fold.Ed25519P256{})
	if info, _ := a.Info(ctx, &abci.RequestInfo{}); info.LastBlockHeight != 0 || !errors.Is(a.Skipped()[0].Err, snapshot.ErrNotCanonical) {
		t.Fatalf("loaded %d, skipped %v", info.LastBlockHeight, a.Skipped())
	}
}

func TestSnapshotAtRootKeys(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(1)
	next := key(t, "next root")
	o := op.Op{ChainID: []byte(chainID), Counter: uint64(len(w.log) + 1), NotAfter: w.time + params.Day, Kind: op.KindRootKeys}
	ks, err := op.NewPubKeys(pub(&next))
	if err != nil {
		t.Fatal(err)
	}
	o.Body.RootKeys = op.RootKeys{Keys: ks, Threshold: 1}
	if res := w.block(w.sign(&o, &next)); !res.TxResults[0].IsOK() {
		t.Fatalf("root keys: %v", res.TxResults[0])
	}
	if fmt.Sprint(w.heights()) != "[2]" {
		t.Fatalf("snapshots: %v", w.heights())
	}
	r := verifyFile(t, w, w.snapshotFile(2), 2)
	if len(r.Control.Ops) != 1 {
		t.Fatalf("control operations: %d", len(r.Control.Ops))
	}
}

func oldFormatFile(t testing.TB, st *state.State) []byte {
	t.Helper()
	var tk snapshot.Taker
	f := tk.File(st, 3, start+30, 2, 1<<20)
	b := codec.AppendArray(nil, 3)
	b = codec.AppendUint(b, 1)
	b = codec.AppendArray(b, 0)
	return codec.AppendBytes(b, f.Append(nil))
}

func sha256Of(b []byte) [32]byte { return sha256.Sum256(b) }

func TestConfigValidate(t *testing.T) {
	good := DefaultConfig(t.TempDir())
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Config{
		func() Config { c := good; c.Retain, c.RetainSeconds = true, retainFloor; return c }(),
		func() Config { c := good; c.Retain, c.RetainBytes = true, 1<<30; return c }(),
		func() Config { c := good; c.RetainSeconds = 0; return c }(),
		func() Config { c := good; c.SnapshotSeconds = 40 * 86400; return c }(),
	} {
		if err := c.Validate(); err != nil {
			t.Fatalf("%+v: %v", c, err)
		}
	}
	for _, edit := range []func(*Config){
		func(c *Config) { c.Dir = "relative" },
		func(c *Config) { c.SnapshotOps = 0 },
		func(c *Config) { c.SnapshotSeconds = 0 },
		func(c *Config) { c.SnapshotMinSeconds = c.SnapshotSeconds + 1 },
		func(c *Config) { c.SnapshotKeep = 1 },
		func(c *Config) { c.SnapshotKeep = 65 },
		func(c *Config) { c.VerifyThreads = 0 },
		func(c *Config) { c.VerifyThreads = 65 },
		func(c *Config) { c.TimeTolerance = 0 },
		func(c *Config) { c.HaltHeight = -1 },
		func(c *Config) { c.WakeBound = 0 },
		func(c *Config) { c.RenewalSeconds = 0 },
		func(c *Config) { c.GuardSeconds = 0 },
		func(c *Config) { c.GuardSeconds = 86401 },
		func(c *Config) { c.ClockError = 0 },
		func(c *Config) { c.ClockError = 3601 },
		func(c *Config) { c.Retain, c.RetainSeconds = true, retainFloor-1 },
		func(c *Config) { c.Retain, c.RetainSeconds = true, retainCeiling+1 },
		func(c *Config) { c.Retain, c.SnapshotSeconds, c.SnapshotMinSeconds = true, c.RetainSeconds+1, 0 },
		func(c *Config) { c.RetainBytes = 1 << 30 },
		func(c *Config) { c.Retain, c.RetainBytes = true, -1 },
	} {
		c := good
		edit(&c)
		if err := c.Validate(); err != ErrConfig {
			t.Fatalf("%+v: %v", c, err)
		}
	}
}

func TestPruneFailureStillAdvances(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("uses chflags")
	}
	w := newNet(t, 4)
	var got []error
	w.app.snaps.onResult = func(_ int64, _ time.Duration, err error) { got = append(got, err) }
	w.blocks(4)
	stuck := w.app.store.path(2)
	if err := exec.Command("chflags", "uchg", stuck).Run(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { exec.Command("chflags", "nouchg", stuck).Run() })
	w.blocks(2)
	if len(got) != 3 || !errors.Is(got[2], ErrSnapshotPrune) || w.app.snaps.last != 6 || len(w.app.snaps.applied) != 0 {
		t.Fatalf("after a failed removal: %v, last %d, %d operations", got, w.app.snaps.last, len(w.app.snaps.applied))
	}
	if fmt.Sprint(w.heights()) != "[2 4 6]" {
		t.Fatalf("files: %v", w.heights())
	}
	if err := exec.Command("chflags", "nouchg", stuck).Run(); err != nil {
		t.Fatal(err)
	}
	w.blocks(2)
	if got[3] != nil || fmt.Sprint(w.heights()) != "[6 8]" {
		t.Fatalf("after the removal works again: %v %v", got, w.heights())
	}
}

func TestKeepIgnoresOldFormatFiles(t *testing.T) {
	w := newNet(t, 4)
	w.app.cfg.SnapshotKeep = 3
	w.blocks(4)
	if err := os.WriteFile(w.app.store.path(3), oldFormatFile(t, w.app.s), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(fold.Ed25519P256{}, w.app.cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.clock = w.app.clock
	w.replayOn(a)
	w.app = a
	w.blocks(2)
	if fmt.Sprint(w.heights()) != "[2 4 6]" {
		t.Fatalf("kept: %v", w.heights())
	}
}

func TestFirstSnapshotAtTheFirstBlock(t *testing.T) {
	w := newNet(t, 4)
	w.app.snaps.tried = false
	w.app.cfg.SnapshotOps, w.app.cfg.SnapshotSeconds, w.app.cfg.SnapshotMinSeconds = 1<<20, 1<<40, 1<<30
	w.blocks(1)
	if fmt.Sprint(w.heights()) != "[1]" {
		t.Fatalf("snapshots after the first block: %v", w.heights())
	}
	r := verifyFile(t, w, w.snapshotFile(1), 1)
	if r.AnchorsPrev.Len() != 4 {
		t.Fatalf("the genesis set in the first snapshot: %d", r.AnchorsPrev.Len())
	}
	w.blocks(3)
	if fmt.Sprint(w.heights()) != "[1]" {
		t.Fatalf("the first block's rule wrote again: %v", w.heights())
	}
	a := newApp(t, w.dir, fold.Ed25519P256{})
	a.cfg = w.app.cfg
	a.clock = w.app.clock
	w.replayOn(a)
	w.app = a
	w.blocks(2)
	if fmt.Sprint(w.heights()) != "[1]" {
		t.Fatalf("an anchor that loaded a snapshot wrote one at its next block: %v", w.heights())
	}
}

func TestSnapshotAtEverySetChange(t *testing.T) {
	w := newNet(t, 4)
	w.app.cfg.SnapshotOps, w.app.cfg.SnapshotSeconds, w.app.cfg.SnapshotMinSeconds, w.app.cfg.SnapshotKeep = 1<<20, 1<<40, 1<<30, 8
	w.app.store.keep = 8
	w.blocks(2)
	w.block(w.anchorSet([]op.ValidatorKey{validatorOf(&w.anchors[3])}, nil, uint64(len(w.log)+1)))
	w.blocks(2)
	if fmt.Sprint(w.heights()) != "[3]" {
		t.Fatalf("snapshots around a set change: %v", w.heights())
	}
	r := verifyFile(t, w, w.snapshotFile(3), 3)
	if r.AnchorsPrev.Len() != 4 || len(r.State.Control().Anchors) != 3 {
		t.Fatalf("anchors before and after the block: %d %d", r.AnchorsPrev.Len(), len(r.State.Control().Anchors))
	}
}

func TestFailedFirstSnapshotFollowsTheSchedule(t *testing.T) {
	w := newNet(t, 4)
	w.app.snaps.tried = false
	w.app.cfg.SnapshotOps, w.app.cfg.SnapshotSeconds, w.app.cfg.SnapshotMinSeconds = 1<<20, 1<<40, 1<<30
	var got []error
	w.app.snaps.onResult = func(_ int64, _ time.Duration, err error) { got = append(got, err) }
	w.app.snaps.origin[0] ^= 1
	w.blocks(3)
	if len(got) != 1 || !errors.Is(got[0], snapshot.ErrOrigin) || len(w.heights()) != 0 {
		t.Fatalf("a failed first snapshot was tried again at every block: %v %v", got, w.heights())
	}
}
