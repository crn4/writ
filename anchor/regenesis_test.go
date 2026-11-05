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
	a := newApp(t, t.TempDir(), fold.Ed25519P256{})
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
	if _, err := a.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Time: time.Unix(int64(r.GenesisTime), 0), Height: int64(r.Height) + 1}); err != nil {
		t.Fatalf("the first block of the new chain: %v", err)
	}
}
