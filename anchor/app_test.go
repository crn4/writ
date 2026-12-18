package anchor

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var update = flag.Bool("update", false, "rewrite the golden trace")

const (
	start   = 1_800_000_000
	chainID = "writ-test"
)

var ctx = context.Background()

type testNet struct {
	t       testing.TB
	root    sig.PrivateKey
	anchors []sig.PrivateKey
	g       genesis.Genesis
	dir     string
	app     *App
	log     []record
	chain   string
	time    uint64
}

func key(t testing.TB, seed string) sig.PrivateKey {
	t.Helper()
	s := sha256.Sum256([]byte(seed))
	k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return o
}

func validatorOf(k *sig.PrivateKey) op.ValidatorKey {
	var v op.ValidatorKey
	p := k.Public()
	copy(v[:], p.AppendBytes(nil))
	return v
}

func newNet(t testing.TB, n int) *testNet {
	t.Helper()
	w := &testNet{t: t, root: key(t, "root"), time: start}
	w.g = genesis.Genesis{ChainID: chainID, Time: start, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pub(&w.root))}}
	for i := range n {
		v, f := key(t, fmt.Sprintf("validator %d", i)), key(t, fmt.Sprintf("freshness %d", i))
		w.anchors = append(w.anchors, v)
		w.g.Anchors = append(w.g.Anchors, genesis.Anchor{Validator: fmt.Sprintf("%x", validatorOf(&v)), Freshness: genesis.KeyOf(pub(&f))})
	}
	w.dir = t.TempDir()
	w.app = newApp(t, w.dir, fold.Ed25519P256{})
	if _, err := w.app.InitChain(ctx, w.initRequest()); err != nil {
		t.Fatal(err)
	}
	w.app.snaps.tried = true
	return w
}

func (w *testNet) chainName() string {
	if w.chain != "" {
		return w.chain
	}
	return chainID
}

type record struct {
	txs  [][]byte
	at   time.Time
	hash []byte
}

func newApp(t testing.TB, dir string, v fold.Verifier) *App {
	t.Helper()
	cfg := DefaultConfig(dir)
	cfg.SnapshotOps, cfg.SnapshotMinSeconds = 2, 0
	a, err := New(v, cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.clock = func() time.Time { return time.Unix(int64(a.time)+2, 0) }
	return a
}

func (w *testNet) initRequest() *abci.RequestInitChain {
	w.t.Helper()
	state, err := genesis.Marshal(&w.g)
	if err != nil {
		w.t.Fatal(err)
	}
	req := &abci.RequestInitChain{ChainId: chainID, Time: time.Unix(start, 0), AppStateBytes: state, InitialHeight: 1}
	for i := range w.anchors {
		v := validatorOf(&w.anchors[i])
		req.Validators = append(req.Validators, abci.Ed25519ValidatorUpdate(v[:], 1))
	}
	return req
}

func (w *testNet) sign(o *op.Op, keys ...*sig.PrivateKey) []byte {
	w.t.Helper()
	lim := params.Default().Limits
	d, err := draft.New(o, op.KeyID{}, &lim)
	if err != nil {
		w.t.Fatal(err)
	}
	if o.Author.IsRoot() {
		if err := d.SignRoot(&w.root, 0, 1, rand.Reader); err != nil {
			w.t.Fatal(err)
		}
	}
	for _, k := range keys {
		if _, err := d.Sign(k, rand.Reader); err != nil {
			w.t.Fatal(err)
		}
	}
	b, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		w.t.Fatal(err)
	}
	return b
}

func (w *testNet) grant(subject *sig.PrivateKey, counter uint64) []byte {
	w.t.Helper()
	p, _ := op.NewPath("t1")
	a, _ := op.NewArea(op.AreaItem{Path: p, Subtree: true})
	c, _ := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: a})
	o := op.Op{ChainID: []byte(w.chainName()), Counter: counter, NotAfter: w.time + params.Day, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: pub(subject), Label: []byte(fmt.Sprintf("admin%d", counter)), Caps: c, NodeLimit: 2, DeviceLimit: 2,
		FactLimit: 20, Term: max(w.time, start) + 30*params.Day}
	return w.sign(&o, subject)
}

func (w *testNet) anchorSet(remove []op.ValidatorKey, add []op.Anchor, counter uint64, keys ...*sig.PrivateKey) []byte {
	w.t.Helper()
	rm, err := op.NewValidators(remove...)
	if err != nil {
		w.t.Fatal(err)
	}
	ad, err := op.NewAnchors(add...)
	if err != nil {
		w.t.Fatal(err)
	}
	o := op.Op{ChainID: []byte(w.chainName()), Counter: counter, NotAfter: w.time + params.Day, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rm, Add: ad}
	return w.sign(&o, keys...)
}

func (w *testNet) block(txs ...[]byte) *abci.ResponseFinalizeBlock {
	w.t.Helper()
	w.time += 10
	at := time.Unix(int64(w.time), 0)
	prep, err := w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: txs, MaxTxBytes: 1 << 20, Time: at, Height: w.app.height + 1})
	if err != nil {
		w.t.Fatal(err)
	}
	proc, err := w.app.ProcessProposal(ctx, &abci.RequestProcessProposal{Txs: prep.Txs, Time: at, Height: w.app.height + 1})
	if err != nil || !proc.IsAccepted() {
		w.t.Fatalf("own proposal refused: %v %v", proc, err)
	}
	res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: prep.Txs, Time: at, Height: w.app.height + 1})
	if err != nil {
		w.t.Fatal(err)
	}
	w.log = append(w.log, record{prep.Txs, at, res.AppHash})
	if _, err := w.app.Commit(ctx, &abci.RequestCommit{}); err != nil {
		w.t.Fatal(err)
	}
	return res
}

func TestInitChainRefuses(t *testing.T) {
	w := newNet(t, 4)
	v := validatorOf(&w.anchors[0])
	for _, c := range []struct {
		name string
		edit func(*abci.RequestInitChain)
		want error
	}{
		{"chain id", func(r *abci.RequestInitChain) { r.ChainId = "other" }, ErrChainID},
		{"time", func(r *abci.RequestInitChain) { r.Time = time.Unix(start+1, 0) }, ErrTime},
		{"missing validator", func(r *abci.RequestInitChain) { r.Validators = r.Validators[1:] }, ErrValidators},
		{"duplicate validator", func(r *abci.RequestInitChain) { r.Validators[1] = r.Validators[0] }, ErrValidators},
		{"power", func(r *abci.RequestInitChain) { r.Validators[0] = abci.Ed25519ValidatorUpdate(v[:], 2) }, ErrValidators},
		{"foreign validator", func(r *abci.RequestInitChain) {
			r.Validators[0] = abci.Ed25519ValidatorUpdate(make([]byte, 32), 1)
		}, ErrValidators},
		{"extra validator", func(r *abci.RequestInitChain) {
			r.Validators = append(r.Validators, abci.Ed25519ValidatorUpdate(make([]byte, 32), 1))
		}, ErrValidators},
		{"app state", func(r *abci.RequestInitChain) { r.AppStateBytes = []byte("{}}") }, genesis.ErrInvalid},
		{"initial height", func(r *abci.RequestInitChain) { r.InitialHeight = 0 }, ErrHeight},
	} {
		t.Run(c.name, func(t *testing.T) {
			req := w.initRequest()
			c.edit(req)
			if _, err := newApp(t, t.TempDir(), fold.Ed25519P256{}).InitChain(ctx, req); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestNotStarted(t *testing.T) {
	a := newApp(t, t.TempDir(), fold.Ed25519P256{})
	if _, err := a.CheckTx(ctx, &abci.RequestCheckTx{}); err != ErrNotStarted {
		t.Fatal(err)
	}
	if _, err := a.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Height: 1}); err != ErrNotStarted {
		t.Fatal(err)
	}
	if info, _ := a.Info(ctx, &abci.RequestInfo{}); info.LastBlockHeight != 0 || info.LastBlockAppHash != nil {
		t.Fatalf("info before InitChain: %v", info)
	}
}

func TestBlockFlow(t *testing.T) {
	w := newNet(t, 4)
	admin := key(t, "admin")
	grant := w.grant(&admin, 1)
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: []byte("garbage")}); r.IsOK() {
		t.Fatal("garbage passed CheckTx")
	}
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: grant}); !r.IsOK() {
		t.Fatalf("grant refused: %s", r.Log)
	}
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: grant}); r.IsOK() {
		t.Fatal("the same counter passed CheckTx twice")
	}
	at := time.Unix(start+10, 0)
	prep, err := w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{
		Txs: [][]byte{[]byte("garbage"), grant, grant}, MaxTxBytes: 1 << 20, Time: at, Height: 1})
	if err != nil || len(prep.Txs) != 1 || string(prep.Txs[0]) != string(grant) {
		t.Fatalf("prepare kept %d txs: %v", len(prep.Txs), err)
	}
	for _, txs := range [][][]byte{{[]byte("garbage")}, {grant, grant}} {
		if r, _ := w.app.ProcessProposal(ctx, &abci.RequestProcessProposal{Txs: txs, Time: at, Height: 1}); r.IsAccepted() {
			t.Fatal("a proposal with a failing tx was accepted")
		}
	}
	if r, _ := w.app.ProcessProposal(ctx, &abci.RequestProcessProposal{Txs: prep.Txs, Time: time.Unix(start-1, 0), Height: 1}); r.IsAccepted() {
		t.Fatal("a proposal before the genesis time was accepted")
	}
	if _, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: prep.Txs, Time: at, Height: 2}); err != ErrHeight {
		t.Fatalf("height gap: %v", err)
	}
	res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: prep.Txs, Time: at, Height: 1})
	if err != nil || len(res.TxResults) != 1 || !res.TxResults[0].IsOK() || len(res.ValidatorUpdates) != 0 {
		t.Fatalf("finalize: %v %v", res, err)
	}
	info, _ := w.app.Info(ctx, &abci.RequestInfo{})
	if h := w.app.s.AppHash(); info.LastBlockHeight != 1 || string(info.LastBlockAppHash) != string(h[:]) || string(res.AppHash) != string(h[:]) {
		t.Fatalf("info after the block: %v", info)
	}
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: grant}); r.IsOK() {
		t.Fatal("a committed operation passed CheckTx again")
	}
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: grant, Type: abci.CheckTxType_Recheck}); r.IsOK() {
		t.Fatal("a committed operation passed the recheck")
	}
}

func TestPrepareFitsMaxBytes(t *testing.T) {
	w := newNet(t, 4)
	a, b := key(t, "a"), key(t, "b")
	ga, gb := w.grant(&a, 1), w.grant(&b, 2)
	at := time.Unix(start+10, 0)
	prep, err := w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{ga, gb}, MaxTxBytes: int64(len(ga) + 8), Time: at, Height: 1})
	if err != nil || len(prep.Txs) != 1 {
		t.Fatalf("kept %d txs: %v", len(prep.Txs), err)
	}
	prep, err = w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{gb, ga}, MaxTxBytes: 1 << 20, Time: at, Height: 1})
	if err != nil || len(prep.Txs) != 1 || string(prep.Txs[0]) != string(ga) {
		t.Fatalf("a later counter must go after its predecessor is dropped: %d %v", len(prep.Txs), err)
	}
}

func TestPrepareCapsTheProposal(t *testing.T) {
	for _, c := range []struct {
		name     string
		proposal func(ga []byte) int64
		kept     int
	}{
		{"no cap", func([]byte) int64 { return 0 }, 2},
		{"a cap above both", func([]byte) int64 { return 1 << 20 }, 2},
		{"a cap for one", func(ga []byte) int64 { return int64(len(ga) + 8) }, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newNet(t, 4)
			a, b := key(t, "a"), key(t, "b")
			ga, gb := w.grant(&a, 1), w.grant(&b, 2)
			w.app.proposal = c.proposal(ga)
			prep, err := w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{ga, gb}, MaxTxBytes: 1 << 20, Time: time.Unix(start+10, 0), Height: 1})
			if err != nil || len(prep.Txs) != c.kept {
				t.Fatalf("kept %d txs, want %d: %v", len(prep.Txs), c.kept, err)
			}
		})
	}
}

func TestValidatorUpdates(t *testing.T) {
	w := newNet(t, 7)
	nv, nf := key(t, "new validator"), key(t, "new freshness")
	gone := validatorOf(&w.anchors[3])
	res := w.block(w.anchorSet([]op.ValidatorKey{gone}, []op.Anchor{{Validator: validatorOf(&nv), Freshness: pub(&nf)}}, 1, &nf))
	if len(res.TxResults) != 1 || !res.TxResults[0].IsOK() {
		t.Fatalf("anchor set: %v", res.TxResults)
	}
	want := map[string]int64{fmt.Sprintf("%x", gone[:]): 0, fmt.Sprintf("%x", validatorOf(&nv)): 1}
	if len(res.ValidatorUpdates) != 2 {
		t.Fatalf("updates: %v", res.ValidatorUpdates)
	}
	for _, u := range res.ValidatorUpdates {
		if p, ok := want[fmt.Sprintf("%x", u.PubKey.GetEd25519())]; !ok || p != u.Power {
			t.Fatalf("update %x power %d", u.PubKey.GetEd25519(), u.Power)
		}
	}
	if res := w.block(); len(res.ValidatorUpdates) != 0 {
		t.Fatalf("an empty block changed validators: %v", res.ValidatorUpdates)
	}
}

func TestVoteExtensions(t *testing.T) {
	a := newApp(t, t.TempDir(), fold.Ed25519P256{})
	if r, _ := a.VerifyVoteExtension(ctx, &abci.RequestVerifyVoteExtension{VoteExtension: []byte{1}}); r.IsAccepted() {
		t.Fatal("a vote extension was accepted")
	}
	if r, _ := a.VerifyVoteExtension(ctx, &abci.RequestVerifyVoteExtension{}); !r.IsAccepted() {
		t.Fatal("an empty vote extension was refused")
	}
}

func TestGoldenTrace(t *testing.T) {
	w := newNet(t, 4)
	var out strings.Builder
	info, _ := w.app.Info(ctx, &abci.RequestInfo{})
	fmt.Fprintf(&out, "info %s\n", info.String())
	admin, member := key(t, "admin"), key(t, "member")
	for i, txs := range [][][]byte{{w.grant(&admin, 1)}, nil, {w.grant(&member, 2), []byte("garbage")}} {
		fmt.Fprintf(&out, "block %d %s\n", i+1, w.block(txs...).String())
	}
	res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: [][]byte{[]byte("garbage")}, Time: time.Unix(int64(w.time+10), 0), Height: 4})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(&out, "block 4 %s\n", res.String())
	path := filepath.Join("testdata", "trace.golden")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.String() != string(want) {
		t.Fatalf("trace differs from %s (run with -update after checking the change):\n%s", path, out.String())
	}
}

func TestCheckTxBeforeRecheck(t *testing.T) {
	w := newNet(t, 4)
	a, b := key(t, "a"), key(t, "b")
	w.block(w.grant(&a, 1))
	late := w.grant(&b, 2)
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: late}); !r.IsOK() {
		t.Fatalf("a tx after the block: %s", r.Log)
	}
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: late, Type: abci.CheckTxType_Recheck}); !r.IsOK() {
		t.Fatalf("the recheck of a tx checked between the block and its commit: %s", r.Log)
	}
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: late, Type: abci.CheckTxType_Recheck}); r.IsOK() {
		t.Fatal("a second recheck in the same pass applied the tx twice")
	}
}

func TestFinalizeReportsFailedTxs(t *testing.T) {
	w := newNet(t, 4)
	a := key(t, "a")
	res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: [][]byte{[]byte("garbage"), w.grant(&a, 1)},
		Time: time.Unix(start+10, 0), Height: 1})
	if err != nil || len(res.TxResults) != 2 || res.TxResults[0].IsOK() || res.TxResults[0].Codespace != codespace || !res.TxResults[1].IsOK() {
		t.Fatalf("results: %v %v", res, err)
	}
}

func TestSeconds(t *testing.T) {
	for _, c := range []struct {
		in   time.Time
		want uint64
		err  bool
	}{
		{time.Unix(start, 0), start, false},
		{time.Unix(start, 999_999_999), start, false},
		{time.Unix(1, 0), 1, false},
		{time.Unix(0, 0), 0, true},
		{time.Unix(-5, 0), 0, true},
	} {
		got, err := seconds(c.in)
		if got != c.want || (err != nil) != c.err {
			t.Fatalf("%v: %d %v", c.in, got, err)
		}
	}
}

func TestSameSecondBlocks(t *testing.T) {
	w := newNet(t, 4)
	a, b := key(t, "a"), key(t, "b")
	blocks := [][][]byte{{w.grant(&a, 1)}, {w.grant(&b, 2)}}
	for i, at := range []time.Time{time.Unix(start+10, 0), time.Unix(start+10, 500_000_000)} {
		res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: blocks[i], Time: at, Height: int64(i + 1)})
		if err != nil || len(res.TxResults) != 1 || !res.TxResults[0].IsOK() {
			t.Fatalf("block %d: %v %v", i+1, res, err)
		}
		if _, err := w.app.Commit(ctx, &abci.RequestCommit{}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestValidatorDiff(t *testing.T) {
	k := func(b byte) state.Anchor { return state.Anchor{Validator: op.ValidatorKey{b}} }
	for _, c := range []struct {
		name          string
		before, after []state.Anchor
		want          map[byte]int64
	}{
		{"same", []state.Anchor{k(1), k(2)}, []state.Anchor{k(2), k(1)}, map[byte]int64{}},
		{"remove", []state.Anchor{k(1), k(2)}, []state.Anchor{k(1)}, map[byte]int64{2: 0}},
		{"add", []state.Anchor{k(1)}, []state.Anchor{k(1), k(3)}, map[byte]int64{3: 1}},
		{"swap", []state.Anchor{k(1), k(2)}, []state.Anchor{k(1), k(3)}, map[byte]int64{2: 0, 3: 1}},
	} {
		got := validatorUpdates(c.before, c.after)
		if len(got) != len(c.want) {
			t.Fatalf("%s: %v", c.name, got)
		}
		for i, u := range got {
			key := u.PubKey.GetEd25519()
			if p, ok := c.want[key[0]]; !ok || p != u.Power || (i > 0 && got[i-1].PubKey.GetEd25519()[0] >= key[0]) {
				t.Fatalf("%s: %v", c.name, got)
			}
		}
	}
}

func TestAnchorSetLimitPerBlock(t *testing.T) {
	w := newNet(t, 7)
	v := func(i int) op.ValidatorKey { return validatorOf(&w.anchors[i]) }
	two := w.anchorSet([]op.ValidatorKey{v(0), v(1)}, nil, 1)
	one := w.anchorSet([]op.ValidatorKey{v(2)}, nil, 2)
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: two}); !r.IsOK() {
		t.Fatalf("two of seven: %s", r.Log)
	}
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: one}); r.IsOK() {
		t.Fatal("a third of the set changed by two operations of one block passed CheckTx")
	}
	res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: [][]byte{two, one}, Time: time.Unix(start+10, 0), Height: 1})
	if err != nil || !res.TxResults[0].IsOK() || res.TxResults[1].IsOK() || len(res.ValidatorUpdates) != 2 {
		t.Fatalf("one block: %v %v", res, err)
	}
	w.time = start + 10
	if res := w.block(one); len(res.TxResults) != 1 || !res.TxResults[0].IsOK() || len(res.ValidatorUpdates) != 1 {
		t.Fatalf("the next block: %v", res)
	}
}

func TestResponsesOwnTheirHash(t *testing.T) {
	w := newNet(t, 4)
	a, b := key(t, "a"), key(t, "b")
	first := w.block(w.grant(&a, 1))
	info, _ := w.app.Info(ctx, &abci.RequestInfo{})
	kept, keptInfo := string(first.AppHash), string(info.LastBlockAppHash)
	if second := w.block(w.grant(&b, 2)); string(second.AppHash) == kept {
		t.Fatal("the second block did not change the state")
	}
	if string(first.AppHash) != kept || string(info.LastBlockAppHash) != keptInfo {
		t.Fatal("a later block changed the AppHash of an earlier response")
	}
}

func TestProposalBounds(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(2)
	now := w.app.clock()
	next := w.app.height + 1
	for _, c := range []struct {
		name   string
		at     time.Time
		height int64
		halt   int64
		ok     bool
	}{
		{"within tolerance", now.Add(59 * time.Second), next, 0, true},
		{"ahead of the clock", now.Add(61 * time.Second), next, 0, false},
		{"at the halt height", now, next, next, true},
		{"above the halt height", now, next, next - 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w.app.cfg.HaltHeight = c.halt
			res, err := w.app.ProcessProposal(ctx, &abci.RequestProcessProposal{Time: c.at, Height: c.height})
			if err != nil || res.IsAccepted() != c.ok {
				t.Fatalf("accepted %v, want %v: %v", res.IsAccepted(), c.ok, err)
			}
		})
	}
	w.app.cfg.HaltHeight = next - 1
	k := key(t, "member")
	prep, err := w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{w.grant(&k, 1)}, MaxTxBytes: 1 << 20, Time: now, Height: next})
	if err != nil || len(prep.Txs) != 0 {
		t.Fatalf("a proposal above the halt height: %v %d", err, len(prep.Txs))
	}
	if _, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Time: now, Height: next}); !errors.Is(err, ErrHalted) {
		t.Fatalf("a block above the halt height: %v", err)
	}
	w.app.cfg.HaltHeight = 0
}

func TestNoOpsInASecondTaken(t *testing.T) {
	w := newNet(t, 4)
	a, b := key(t, "a"), key(t, "b")
	w.block(w.grant(&a, 1))
	ga := w.grant(&b, 2)
	next := w.app.height + 1
	for _, c := range []struct {
		name string
		at   time.Time
		keep int
	}{
		{"same second", time.Unix(int64(w.time), 0), 0},
		{"same second, later millisecond", time.Unix(int64(w.time), 900_000_000), 0},
		{"next second", time.Unix(int64(w.time)+1, 0), 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			prep, err := w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{ga}, MaxTxBytes: 1 << 20, Time: c.at, Height: next})
			if err != nil || len(prep.Txs) != c.keep {
				t.Fatalf("prepare kept %d txs, want %d: %v", len(prep.Txs), c.keep, err)
			}
			r, err := w.app.ProcessProposal(ctx, &abci.RequestProcessProposal{Txs: [][]byte{ga}, Time: c.at, Height: next})
			if err != nil || r.IsAccepted() != (c.keep == 1) {
				t.Fatalf("a proposal with an operation accepted %v: %v", r.IsAccepted(), err)
			}
			r, err = w.app.ProcessProposal(ctx, &abci.RequestProcessProposal{Time: c.at, Height: next})
			if err != nil || !r.IsAccepted() {
				t.Fatalf("an empty proposal refused: %v", err)
			}
		})
	}
	g := time.Unix(start, 0)
	fresh := newNet(t, 4)
	prep, err := fresh.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{fresh.grant(&a, 1)}, MaxTxBytes: 1 << 20, Time: g, Height: 1})
	if err != nil || len(prep.Txs) != 0 {
		t.Fatalf("the first block at the genesis time kept %d txs: %v", len(prep.Txs), err)
	}
}

func TestNextBlock(t *testing.T) {
	w := newNet(t, 7)
	var got time.Duration
	w.app.pace = func(d time.Duration) { got = d }
	w.app.cfg.RenewalSeconds = 100
	w.block()
	head := time.Unix(int64(w.app.time), 0)
	for _, c := range []struct {
		name string
		now  time.Time
		want time.Duration
	}{
		{"at the head", head, 100 * time.Second},
		{"halfway", head.Add(40 * time.Second), 60 * time.Second},
		{"renewal due", head.Add(100 * time.Second), time.Millisecond},
		{"renewal overdue", head.Add(time.Hour), time.Millisecond},
	} {
		if d := w.app.nextBlock(c.now); d != c.want {
			t.Fatalf("%s: next block in %v, want %v", c.name, d, c.want)
		}
	}
	if got != w.app.nextBlock(w.app.clock()) {
		t.Fatalf("commit paced %v", got)
	}
	nv, nf := key(t, "new validator"), key(t, "new freshness")
	w.block(w.anchorSet([]op.ValidatorKey{validatorOf(&w.anchors[3])}, []op.Anchor{{Validator: validatorOf(&nv), Freshness: pub(&nf)}}, 1, &nf))
	for i := range 2 {
		if got != time.Millisecond {
			t.Fatalf("block %d after the anchor set paced %v", i, got)
		}
		w.block()
	}
	if got != 98*time.Second {
		t.Fatalf("after the update took effect paced %v", got)
	}
}

func TestWakeBound(t *testing.T) {
	w := newNet(t, 4)
	w.block()
	admin := key(t, "admin")
	grant := w.grant(&admin, 1)
	now := time.Unix(int64(w.app.time)+100, 0)
	w.app.clock = func() time.Time { return now }
	bound := time.Duration(w.app.cfg.WakeBound) * time.Second
	for _, c := range []struct {
		name string
		at   time.Time
		ops  bool
	}{
		{"current", now.Add(-time.Second), true},
		{"at the bound", now.Add(-bound), true},
		{"asleep", now.Add(-bound - time.Second), false},
	} {
		prep, err := w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{grant}, MaxTxBytes: 1 << 20, Time: c.at, Height: w.app.height + 1})
		if err != nil || (len(prep.Txs) == 1) != c.ops {
			t.Fatalf("%s: prepare kept %d txs: %v", c.name, len(prep.Txs), err)
		}
		proc, err := w.app.ProcessProposal(ctx, &abci.RequestProcessProposal{Txs: [][]byte{grant}, Time: c.at, Height: w.app.height + 1})
		if err != nil || proc.IsAccepted() != c.ops {
			t.Fatalf("%s: process accepted %v: %v", c.name, proc.IsAccepted(), err)
		}
		empty, err := w.app.ProcessProposal(ctx, &abci.RequestProcessProposal{Time: c.at, Height: w.app.height + 1})
		if err != nil || !empty.IsAccepted() {
			t.Fatalf("%s: an empty wake block refused", c.name)
		}
	}
}

func TestGuard(t *testing.T) {
	w := newNet(t, 4)
	w.app.guards = true
	w.app.cfg.RenewalSeconds = 10 * params.Day
	w.block()
	admin := key(t, "admin")
	grant := w.grant(&admin, 1)
	now := time.Unix(int64(w.app.time)+1, 0)
	w.app.clock = func() time.Time { return now }
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: grant, Type: abci.CheckTxType_New}); !r.IsOK() {
		t.Fatalf("grant: %s", r.Log)
	}
	x := time.Duration(w.app.cfg.GuardSeconds) * time.Second
	for _, c := range []struct {
		name string
		at   time.Duration
		held bool
	}{
		{"just submitted", 0, false},
		{"at X", x, false},
		{"past X", x + time.Second, true},
	} {
		if got := w.app.held(now.Add(c.at)); got != c.held {
			t.Fatalf("%s: held %v", c.name, got)
		}
	}
	if !w.app.held(now.Add(time.Hour)) {
		t.Fatal("an includable operation stopped holding the guard")
	}
	if w.app.held(now.Add(time.Duration(params.Day)*time.Second + time.Hour)) {
		t.Fatal("an operation past its NotAfter (a poison) holds the guard")
	}
	w.app.guard.keep(now.Add(x+time.Second), x, func([32]byte) bool { return true })
	if !w.app.held(now.Add(x + time.Second)) {
		t.Fatal("an operation still in the mempool was dropped")
	}
	w.app.guard.keep(now.Add(x), x, func([32]byte) bool { return false })
	if !w.app.held(now.Add(x + time.Second)) {
		t.Fatal("an operation not yet past X was dropped while it may still be entering the mempool")
	}
	w.app.guard.keep(now.Add(x+time.Second), x, func([32]byte) bool { return false })
	if w.app.held(now.Add(x + time.Second)) {
		t.Fatal("an operation gone from the mempool holds the guard")
	}
	w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: grant, Type: abci.CheckTxType_Recheck})
	w.app.guard.add(grant, now, uint64(now.Unix())+params.Day)
	w.app.cfg.RenewalSeconds = 1000
	w.block(grant)
	if w.app.held(now.Add(x + time.Second)) {
		t.Fatal("a committed operation holds the guard")
	}
	head := time.Unix(int64(w.app.time), 0)
	due := head.Add(1000 * time.Second)
	for _, c := range []struct {
		name string
		at   time.Time
		held bool
	}{
		{"before the renewal", due.Add(-time.Second), false},
		{"renewal due", due, false},
		{"renewal overdue by X", due.Add(x), true},
	} {
		if got := w.app.held(c.at); got != c.held {
			t.Fatalf("%s: held %v", c.name, got)
		}
	}
}

func TestGuardDropsRecheckFailures(t *testing.T) {
	w := newNet(t, 4)
	w.app.guards = true
	w.block()
	admin := key(t, "admin")
	grant := w.grant(&admin, 1)
	now := time.Unix(int64(w.app.time)+1, 0)
	w.app.clock = func() time.Time { return now }
	w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: grant, Type: abci.CheckTxType_New})
	w.block(grant)
	w.app.guard.add(grant, now, uint64(now.Unix())+params.Day)
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: grant, Type: abci.CheckTxType_Recheck}); r.IsOK() {
		t.Fatal("a committed operation passed the recheck")
	}
	if w.app.held(now.Add(time.Hour)) {
		t.Fatal("an operation evicted by the recheck holds the guard")
	}
}

func TestNextBlockDeadlines(t *testing.T) {
	p := newPeerNet(t)
	a := p.app
	a.cfg.RenewalSeconds = 100 * params.Day
	head := time.Unix(int64(a.time), 0)
	death := time.Unix(int64(start+30*params.Day), 0)
	if d := a.nextBlock(head); d != death.Sub(head) {
		t.Fatalf("the era's death is %v away, paced %v", death.Sub(head), d)
	}
	if d := a.nextBlock(death); d != time.Millisecond {
		t.Fatalf("at the death paced %v", d)
	}
	a.cfg.RenewalSeconds = ^uint64(0)
	if d := a.nextBlock(head); d != death.Sub(head) {
		t.Fatalf("an overflowing renewal paced %v", d)
	}
	a.cfg.HaltHeight = a.height + 3
	if d := a.nextBlock(head); d != time.Millisecond {
		t.Fatalf("below the halt height paced %v", d)
	}
	a.cfg.HaltHeight = a.height
	if d := a.nextBlock(head); d != death.Sub(head) {
		t.Fatalf("at the halt height paced %v", d)
	}
}

func TestNextBlockFar(t *testing.T) {
	w := newNet(t, 4)
	w.app.cfg.RenewalSeconds = ^uint64(0)
	w.block()
	if d := w.app.nextBlock(time.Unix(int64(w.app.time), 0)); d < 100*365*24*time.Hour {
		t.Fatalf("no deadline paced %v", d)
	}
}

func TestRPCBodyBounds(t *testing.T) {
	call, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": uint64(1<<64 - 1), "method": "broadcast_tx_commit", "params": map[string][]byte{"tx": make([]byte, maxTxBytes)}})
	if err != nil {
		t.Fatal(err)
	}
	if len(call) > rpcBodyMin {
		t.Fatalf("the call with the largest operation is %d bytes, over the least max_rpc_body %d", len(call), rpcBodyMin)
	}
	for _, c := range []struct {
		body int64
		ok   bool
	}{{256 << 10, true}, {rpcBodyMin, true}, {rpcBodyMin - 1, false}, {1 << 20, true}, {1<<20 + 1, false}} {
		n := DefaultNodeConfig(t.TempDir())
		n.MaxRPCBody = c.body
		if err := n.Validate(); (err == nil) != c.ok {
			t.Fatalf("max_rpc_body %d: %v", c.body, err)
		}
	}
}

func TestPaceConfigRelations(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(c *NodeConfig)
		ok   bool
	}{
		{"default", func(*NodeConfig) {}, true},
		{"wake bound below the commit timeout and clock error", func(c *NodeConfig) { c.App.WakeBound, c.CommitTimeoutMS = 11, 1000 }, false},
		{"wake bound just above", func(c *NodeConfig) { c.App.WakeBound, c.CommitTimeoutMS = 12, 1000 }, true},
		{"alarm within the wake bound", func(c *NodeConfig) { c.ClockAlarmSeconds = c.App.WakeBound }, false},
		{"clock error too large", func(c *NodeConfig) { c.App.ClockError = 3601 }, false},
		{"two pulse periods past the nodes' lag", func(c *NodeConfig) { c.PulseSeconds = 6 }, false},
		{"two pulse periods at the lag", func(c *NodeConfig) { c.PulseSeconds, c.App.ClockError = 6, 4 }, true},
		{"clock error past the lag", func(c *NodeConfig) { c.PulseSeconds, c.App.ClockError = 1, 10 }, false},
		{"long pulse period with a small clock error", func(c *NodeConfig) { c.PulseSeconds, c.App.ClockError = 9, 1 }, true},
		{"pulse period overflowing", func(c *NodeConfig) { c.PulseSeconds = 1<<63 - 1 }, false},
	} {
		n := DefaultNodeConfig(t.TempDir())
		c.edit(&n)
		if err := n.Validate(); (err == nil) != c.ok {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

func TestGuardOnlyOnAPulsingAnchor(t *testing.T) {
	w := newNet(t, 4)
	w.block()
	admin := key(t, "admin")
	w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: w.grant(&admin, 1), Type: abci.CheckTxType_New})
	if len(w.app.guard.wait) != 0 {
		t.Fatal("a follower without a pulse keeps a guard table")
	}
}
