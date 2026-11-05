package anchor

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/fold"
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

func TestRestartFromSnapshot(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(5)
	a := newApp(t, w.dir, fold.Ed25519P256{})
	info, _ := a.Info(ctx, &abci.RequestInfo{})
	if info.LastBlockHeight != 4 || string(info.LastBlockAppHash) != string(w.log[3].hash) {
		t.Fatalf("info after restart: %v", info)
	}
	if _, err := a.InitChain(ctx, w.initRequest()); err != ErrStarted {
		t.Fatalf("InitChain on a loaded chain: %v", err)
	}
	w.replayOn(a)
	w.app = a
	w.blocks(1)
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
}

func TestSnapshotsKeptAndRetained(t *testing.T) {
	w := newNet(t, 4)
	for _, c := range []struct {
		blocks  int
		seconds uint64
		retain  int64
		kept    []int64
	}{
		{1, 25, 0, nil},
		{1, 25, 0, []int64{2}},
		{2, 25, 0, []int64{2, 4}},
		{1, 25, 2, []int64{2, 4}},
		{2, 25, 4, []int64{4, 6}},
		{0, 5, 4, []int64{4, 6}},
		{0, 0, 0, []int64{4, 6}},
		{2, 0, 0, []int64{6, 8}},
	} {
		w.blocks(c.blocks)
		w.app.cfg.RetainSeconds = c.seconds
		heights, err := w.app.store.Heights()
		if err != nil || fmt.Sprint(heights) != fmt.Sprint(c.kept) {
			t.Fatalf("after %d blocks: %v %v", len(w.log), heights, err)
		}
		res, err := w.app.Commit(ctx, &abci.RequestCommit{})
		if err != nil || res.RetainHeight != c.retain {
			t.Fatalf("retain after %d blocks, %d s: %v %v", len(w.log), c.seconds, res, err)
		}
	}
}

func TestRetainSurvivesRestart(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(7)
	a := newApp(t, w.dir, fold.Ed25519P256{})
	w.replayOn(a)
	if res, err := a.Commit(ctx, &abci.RequestCommit{}); err != nil || res.RetainHeight != 4 {
		t.Fatalf("retain after a restart: %v %v", res, err)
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
		{"flipped chunk byte", func() error {
			b := append([]byte(nil), own...)
			b[len(b)-3] ^= 1
			return os.WriteFile(store.path(6), b, 0o600)
		}},
		{"flipped app hash", func() error {
			b := append([]byte(nil), own...)
			b[10] ^= 1
			return os.WriteFile(store.path(6), b, 0o600)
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
			if fmt.Sprint(a.Skipped()) != "[6]" {
				t.Fatalf("skipped: %v", a.Skipped())
			}
			if _, err := os.Stat(filepath.Join(store.dir, "x.snap.123.tmp")); !os.IsNotExist(err) {
				t.Fatalf("a crash leftover stays: %v", err)
			}
			w.replayOn(a)
			if sv, err := a.store.Load(6); err != nil || sv.Height != 6 {
				t.Fatalf("the damaged snapshot was not written again: %v", err)
			}
		})
	}
}

func TestConfigValidate(t *testing.T) {
	good := DefaultConfig(t.TempDir())
	if err := good.Validate(); err != nil || good.RetainSeconds != 0 {
		t.Fatalf("the default keeps every block: %d %v", good.RetainSeconds, err)
	}
	for _, edit := range []func(*Config){
		func(c *Config) { c.Dir = "relative" },
		func(c *Config) { c.SnapshotInterval = 0 },
		func(c *Config) { c.SnapshotKeep = 0 },
		func(c *Config) { c.ChunkLog = 15 },
		func(c *Config) { c.ChunkBytes = 100 },
		func(c *Config) { c.ChunkBytes = 16_000_000 },
	} {
		c := good
		edit(&c)
		if err := c.Validate(); err != ErrConfig {
			t.Fatalf("%+v: %v", c, err)
		}
	}
}
