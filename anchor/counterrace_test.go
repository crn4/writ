package anchor

import (
	"crypto/sha256"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func TestCheckTxBetweenFinalizeAndRecheck(t *testing.T) {
	w := newNet(t, 4)
	a, b := key(t, "a"), key(t, "b")
	w.block(w.grant(&a, 1))
	enroll := func(counter uint64, name string) []byte {
		n := key(t, name)
		tags, _ := op.NewPaths(mustPath(t, "t1", name))
		o := op.Op{ChainID: []byte(w.chainName()), NotAfter: w.time + params.Day, Author: pub(&a).ID(), HasEra: true,
			Era: op.EraRef{Counter: 1}, Counter: counter, Kind: op.KindEnroll}
		o.Body.Enroll = op.Enroll{Node: pub(&n), WireGuard: sha256.Sum256([]byte(name)), Owner: op.Owner{Area: mustPath(t, "t1")}, Name: []byte(name), Tags: tags}
		return w.sign(&o, &a, &n)
	}
	first, second := enroll(1, "n1"), enroll(2, "n2")
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: first}); !r.IsOK() {
		t.Fatalf("first: %s", r.Log)
	}
	other := w.grant(&b, 2)
	w.time += 10
	at := time.Unix(int64(w.time), 0)
	if _, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: [][]byte{other}, Time: at, Height: w.app.height + 1}); err != nil {
		t.Fatal(err)
	}
	if r, _ := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: second}); !r.IsOK() {
		t.Fatalf("the next operation of an author whose previous one waits in the mempool, checked after FinalizeBlock and before Commit and the recheck: %s", r.Log)
	}
}
