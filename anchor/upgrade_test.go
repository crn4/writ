package anchor

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

func (w *testNet) upgrade(version, at, counter uint64) []byte {
	w.t.Helper()
	o := op.Op{ChainID: []byte(w.chainName()), Counter: counter, NotAfter: w.time + params.Day, Kind: op.KindUpgrade}
	o.Body.Upgrade = op.Upgrade{Version: version, At: at}
	return w.sign(&o)
}

func (w *testNet) toRules(v uint64) uint64 {
	w.t.Helper()
	for cur := w.app.s.Version(w.app.time); cur < v; cur = w.app.s.Version(w.app.time) {
		w.mustBlock(w.upgrade(cur+1, w.time+15, w.app.s.LastCounter(state.NoKey)+1))
		w.block()
		w.block()
	}
	return w.app.s.LastCounter(state.NoKey)
}

func TestUpgradeHaltsTheAnchor(t *testing.T) {
	w := newNet(t, 4)
	a := w.app
	a.cfg.RenewalSeconds = 100 * params.Day
	counter := w.toRules(fold.Rules)
	T := w.time + 40
	if res := w.block(w.upgrade(fold.Rules+1, T, counter+1)); res.TxResults[0].Code != 0 {
		t.Fatalf("Upgrade refused: %s", res.TxResults[0].Log)
	}
	if a.deadline() != T {
		t.Fatalf("the next deadline is %d, T is %d", a.deadline(), T)
	}
	info, err := a.Info(ctx, &abci.RequestInfo{})
	if err != nil || info.AppVersion != 0 || info.Version != Version {
		t.Fatalf("info %+v %v", info, err)
	}
	w.block()
	late := key(t, "late")
	a.clock = func() time.Time { return time.Unix(int64(T)+1, 0) }
	if res, err := a.CheckTx(ctx, &abci.RequestCheckTx{Tx: w.grant(&late, counter+2), Type: abci.CheckTxType_New}); err != nil || res.Code == 0 {
		t.Fatalf("CheckTx at T + 1 s, a low probe before T: %v %v", res, err)
	}
	a.clock = func() time.Time { return time.Unix(int64(a.time)+2, 0) }
	at := time.Unix(int64(T), 0)
	h := a.height + 1
	prep, err := a.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{w.grant(&late, counter+2)}, MaxTxBytes: 1 << 20, Time: at, Height: h})
	if err != nil || len(prep.Txs) != 0 {
		t.Fatalf("a proposal at T: %v %v", prep, err)
	}
	stopped := func(what string) {
		t.Helper()
		select {
		case err := <-a.Fatal():
			if !errors.Is(err, ErrRules) || !strings.Contains(err.Error(), fmt.Sprintf("rules %d from", fold.Rules+1)) {
				t.Fatalf("the stop signal for %s: %v", what, err)
			}
		default:
			t.Fatalf("no stop signal for %s", what)
		}
	}
	stopped("a proposal of its own at T")
	proc, err := a.ProcessProposal(ctx, &abci.RequestProcessProposal{Time: at, Height: h})
	if err != nil || proc.IsAccepted() {
		t.Fatalf("an empty proposal at T: %v %v", proc, err)
	}
	stopped("a proposal at T")
	before := a.hash
	if _, err := a.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Time: at, Height: h}); !errors.Is(err, ErrRules) {
		t.Fatalf("a block at T: %v", err)
	}
	stopped("a block at T")
	if a.hash != before || a.height != h-1 {
		t.Fatal("a refused block at T moved the anchor")
	}
}

func TestCheckTxRefusesUnknownUpgrade(t *testing.T) {
	w := newNet(t, 4)
	counter := w.toRules(fold.Rules)
	if res, err := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: w.upgrade(fold.Rules+1, w.time+100, counter+1), Type: abci.CheckTxType_New}); err != nil || res.Code == 0 {
		t.Fatalf("an Upgrade to rules this release does not implement: %v %v", res, err)
	}
}

func TestUpgradeKeepsTheChainAppVersionInInfo(t *testing.T) {
	w := newNet(t, 4)
	a := w.app
	a.chain.Implements(2)
	T := w.time + 15
	w.block(w.upgrade(1, T, 1))
	w.block()
	if res := w.block(w.upgrade(2, w.time+100, 2)); res.TxResults[0].Code != 0 {
		t.Fatalf("the second Upgrade: %s", res.TxResults[0].Log)
	}
	if a.s.Control().AppVersion != 1 {
		t.Fatalf("the second Upgrade did not fold the first: %+v", a.s.Control())
	}
	info, err := a.Info(ctx, &abci.RequestInfo{})
	if err != nil || info.AppVersion != 0 {
		t.Fatalf("Info after the rules changed: %+v %v", info, err)
	}
}

func TestUpgradeKeepsSnapshotsGoing(t *testing.T) {
	steps := newNet(t, 4)
	steps.blocks(1)
	T := steps.time + 10 + 1000
	o := op.Op{ChainID: []byte(steps.chainName()), Counter: uint64(len(steps.log) + 1), NotAfter: steps.time + params.Day, Kind: op.KindUpgrade}
	o.Body.Upgrade = op.Upgrade{Version: 1, At: T}
	res := steps.block(steps.sign(&o))
	if !res.TxResults[0].IsOK() {
		t.Fatalf("Upgrade: %v", res.TxResults[0])
	}
	steps.blocks(4)
	h := steps.heights()
	if len(h) == 0 {
		t.Fatal("no snapshots after the Upgrade")
	}
	last := h[len(h)-1]
	r := verifyFile(t, steps, steps.snapshotFile(last), int(last))
	if c := r.State.Control(); c.Next != 1 || c.At != T {
		t.Fatalf("control in the snapshot: %+v", c)
	}
	again := newApp(t, steps.dir, fold.Ed25519P256{})
	if again.snaps.last != last || !bytes.Equal(again.snaps.file, steps.snapshotFile(last)) {
		t.Fatalf("loaded %d, want %d", again.snaps.last, last)
	}
	once := newNet(t, 4)
	once.app.cfg.SnapshotOps = 1 << 20
	once.app.cfg.SnapshotSeconds = uint64(steps.log[len(steps.log)-1].at.Unix() - start)
	once.app.cfg.SnapshotMinSeconds = 0
	once.replayOnLog(steps.log)
	if fmt.Sprint(once.heights()) != fmt.Sprint([]int64{last}) || !bytes.Equal(steps.snapshotFile(last), once.snapshotFile(last)) {
		t.Fatal("the snapshot built from the last one differs from the one built from the genesis")
	}
}

func TestUpgradeRefusesToStartPastUnknownRules(t *testing.T) {
	w := newNet(t, 4)
	w.app.chain.Implements(fold.Rules + 1)
	counter := w.toRules(fold.Rules)
	T := w.time + 15
	w.mustBlock(w.upgrade(fold.Rules+1, T, counter+1))
	w.block()
	past := w.app.height
	k, l := key(t, "after T"), key(t, "after T again")
	w.mustBlock(w.grant(&k, counter+2), w.grant(&l, counter+3))
	w.block()
	if hs := w.heights(); len(hs) == 0 || hs[len(hs)-1] < past || w.app.s.Version(w.app.time) != fold.Rules+1 {
		t.Fatalf("no snapshot past T: %v", hs)
	}
	cfg := DefaultConfig(w.dir)
	if _, err := New(fold.Ed25519P256{}, cfg); !errors.Is(err, ErrRules) {
		t.Fatalf("a start from a snapshot past T: %v", err)
	}
}

func TestUpgradeInitChainNeedsTheStatesAppVersion(t *testing.T) {
	w := newNet(t, 4)
	a := newApp(t, t.TempDir(), fold.Ed25519P256{})
	req := w.initRequest()
	req.ConsensusParams = &cmtproto.ConsensusParams{Version: &cmtproto.VersionParams{App: 1}}
	if _, err := a.InitChain(ctx, req); !errors.Is(err, ErrAppVersion) {
		t.Fatalf("InitChain with another application version: %v", err)
	}
}
