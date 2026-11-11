package anchor

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/regenfile"
	"github.com/crn4/writ/snapshot"
)

func TestInitChainFromRegenesis(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(3)
	var tk snapshot.Taker
	f := tk.File(w.app.s, uint64(w.app.height), w.app.time, 2, 1<<20)
	var anchors []op.Anchor
	for i := range 3 {
		fk := key(t, "new freshness "+string(rune('a'+i)))
		anchors = append(anchors, op.Anchor{Validator: validatorOf(&w.anchors[i]), Freshness: pub(&fk)})
	}
	as, err := op.NewAnchors(anchors...)
	if err != nil {
		t.Fatal(err)
	}
	r := &regen.Record{Number: 1, ChainID: []byte(chainID + "-2"), Anchors: as, Height: f.Height, HeaderHash: [32]byte{1},
		AppHash: f.AppHash, GenesisTime: f.Time + 100, AppVersion: 3}
	if err := r.Sign(&w.root, 0, rand.Reader); err != nil {
		t.Fatal(err)
	}
	appState, err := json.Marshal(regenfile.Genesis{Record: r.Append(nil), State: f.Append(nil)})
	if err != nil {
		t.Fatal(err)
	}
	request := func() *abci.RequestInitChain {
		req := &abci.RequestInitChain{ChainId: string(r.ChainID), Time: time.Unix(int64(r.GenesisTime), 0), AppStateBytes: appState,
			InitialHeight: int64(r.Height) + 1}
		for _, a := range anchors {
			req.Validators = append(req.Validators, abci.Ed25519ValidatorUpdate(a.Validator[:], 1))
		}
		return req
	}
	for _, c := range []struct {
		name string
		edit func(*abci.RequestInitChain)
		want error
	}{
		{"chain id", func(q *abci.RequestInitChain) { q.ChainId = chainID }, ErrChainID},
		{"time", func(q *abci.RequestInitChain) { q.Time = q.Time.Add(time.Second) }, ErrTime},
		{"height", func(q *abci.RequestInitChain) { q.InitialHeight = 1 }, ErrHeight},
		{"validators", func(q *abci.RequestInitChain) { q.Validators = q.Validators[1:] }, ErrValidators},
	} {
		t.Run(c.name, func(t *testing.T) {
			q := request()
			c.edit(q)
			if _, err := newApp(t, t.TempDir(), fold.Ed25519P256{}).InitChain(ctx, q); !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
		})
	}
	dir := t.TempDir()
	a := newApp(t, dir, fold.Ed25519P256{})
	res, err := a.InitChain(ctx, request())
	if err != nil {
		t.Fatal(err)
	}
	st, err := f.State()
	if err != nil {
		t.Fatal(err)
	}
	if res.ConsensusParams.GetVersion().GetApp() != 3 {
		t.Fatalf("app version in the consensus params: %v", res.ConsensusParams)
	}
	want := r.Apply(st)
	if string(res.AppHash) != string(want[:]) || a.height != int64(r.Height) || string(a.s.ChainID()) != string(r.ChainID) {
		t.Fatalf("init: %x height %d", res.AppHash, a.height)
	}
	w.chain, w.time, w.app = string(r.ChainID), r.GenesisTime, a
	a.cfg.SnapshotOps, a.cfg.SnapshotSeconds = 1, 1
	k := key(t, "after regenesis")
	fin, err := a.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: [][]byte{w.grant(&k, 4)}, Time: time.Unix(int64(r.GenesisTime), 0), Height: int64(r.Height) + 1})
	if err != nil || !fin.TxResults[0].IsOK() {
		t.Fatalf("the first block of the new chain: %v %v", fin, err)
	}
	if _, err := a.Commit(ctx, &abci.RequestCommit{}); err != nil {
		t.Fatal(err)
	}
	if hs, err := a.store.Heights(); err != nil || len(hs) != 0 || len(a.snaps.applied) != 0 {
		t.Fatalf("a chain after Regenesis keeps snapshots: %v %v, %d operations", hs, err, len(a.snaps.applied))
	}
	again := newApp(t, dir, fold.Ed25519P256{})
	if info, _ := again.Info(ctx, &abci.RequestInfo{}); info.LastBlockHeight != 0 {
		t.Fatalf("a restart after Regenesis loaded %d", info.LastBlockHeight)
	}
	if _, err := again.InitChain(ctx, request()); err != nil || !again.snaps.off {
		t.Fatalf("a restart after Regenesis starts from its genesis: %v", err)
	}
	if fin, err := again.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: [][]byte{w.grant(&k, 4)}, Time: time.Unix(int64(r.GenesisTime), 0),
		Height: int64(r.Height) + 1}); err != nil || string(fin.AppHash) != string(a.hash[:]) {
		t.Fatalf("the replay after a restart: %v", err)
	}
}

func TestRegenesisChunksFitTheLimit(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(4)
	limit := 200
	var tk snapshot.Taker
	f := tk.File(w.app.s, uint64(w.app.height), w.app.time, 14, limit)
	if f.Meta.ChunkLog >= 14 || f.Meta.ChunkLog == 0 {
		t.Fatalf("chunk log %d, %d chunks", f.Meta.ChunkLog, len(f.Chunks))
	}
	for _, c := range f.Chunks {
		if len(c) > limit {
			t.Fatalf("a chunk of %d bytes", len(c))
		}
	}
}
