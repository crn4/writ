package anchor

import (
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
)

func splitTxs(b []byte) [][]byte {
	var txs [][]byte
	for len(b) > 0 && len(txs) < 16 {
		n := int(b[0])
		b = b[1:]
		n = min(n, len(b))
		txs = append(txs, b[:n])
		b = b[n:]
	}
	return txs
}

func joinTxs(txs ...[]byte) []byte {
	var b []byte
	for _, tx := range txs {
		if len(tx) > 255 {
			continue
		}
		b = append(append(b, byte(len(tx))), tx...)
	}
	return b
}

func FuzzProposal(f *testing.F) {
	w := newNet(f, 7)
	a, b := key(f, "fuzz a"), key(f, "fuzz b")
	nv, nf := key(f, "fuzz validator"), key(f, "fuzz freshness")
	f.Add(joinTxs(w.grant(&a, 1), w.grant(&b, 2)))
	f.Add(joinTxs(w.anchorSet([]op.ValidatorKey{validatorOf(&w.anchors[0])}, []op.Anchor{{Validator: validatorOf(&nv), Freshness: pub(&nf)}}, 1, &nf)))
	f.Add(joinTxs([]byte{0x80}, codec.AppendUint(nil, 3)))
	req := w.initRequest()
	f.Fuzz(func(t *testing.T, raw []byte) {
		txs := splitTxs(raw)
		app := newApp(t, t.TempDir(), fold.Ed25519P256{})
		if _, err := app.InitChain(ctx, req); err != nil {
			t.Fatal(err)
		}
		at := time.Unix(start+10, 0)
		for _, tx := range txs {
			app.CheckTx(ctx, &abci.RequestCheckTx{Tx: tx})
		}
		prep, err := app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: txs, MaxTxBytes: 1 << 20, Time: at, Height: 1})
		if err != nil {
			t.Fatal(err)
		}
		proc, err := app.ProcessProposal(ctx, &abci.RequestProcessProposal{Txs: prep.Txs, Time: at, Height: 1})
		if err != nil || !proc.IsAccepted() {
			t.Fatalf("a prepared proposal was refused: %v", err)
		}
		if _, err := app.ProcessProposal(ctx, &abci.RequestProcessProposal{Txs: txs, Time: at, Height: 1}); err != nil {
			t.Fatalf("an unprepared proposal: %v", err)
		}
		res, err := app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: prep.Txs, Time: at, Height: 1})
		if err != nil {
			t.Fatal(err)
		}
		for i, r := range res.TxResults {
			if !r.IsOK() {
				t.Fatalf("prepared tx %d failed in the block: %s", i, r.Log)
			}
		}
		again, err := app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: txs, Time: at.Add(time.Second), Height: 2})
		if err != nil || len(again.TxResults) != len(txs) {
			t.Fatalf("an unprepared block: %v", err)
		}
	})
}
