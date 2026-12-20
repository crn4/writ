//go:build !standunchecked

package anchor

import (
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
)

func TestThisBuildChecksEveryOperation(t *testing.T) {
	at := time.Unix(start+10, 0)
	for _, c := range []struct {
		name    string
		refused func(w *testNet, tx []byte) bool
	}{
		{"CheckTx", func(w *testNet, tx []byte) bool {
			res, err := w.app.CheckTx(ctx, &abci.RequestCheckTx{Tx: tx, Type: abci.CheckTxType_New})
			return err == nil && res.Code != 0
		}},
		{"PrepareProposal", func(w *testNet, tx []byte) bool {
			res, err := w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{tx}, MaxTxBytes: 1 << 20, Time: at, Height: 1})
			return err == nil && len(res.Txs) == 0
		}},
		{"ProcessProposal", func(w *testNet, tx []byte) bool {
			res, err := w.app.ProcessProposal(ctx, &abci.RequestProcessProposal{Txs: [][]byte{tx}, Time: at, Height: 1})
			return err == nil && !res.IsAccepted()
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newNet(t, 4)
			a := key(t, "a")
			if !c.refused(w, w.grant(&a, 2)) {
				t.Fatal("an operation out of turn is taken")
			}
		})
	}
	nc := DefaultNodeConfig(t.TempDir())
	cfg := nc.comet(t.TempDir())
	if cfg.Mempool.MaxTxBytes != maxTxBytes || !cfg.Mempool.Broadcast {
		t.Fatalf("the mempool takes %d bytes, broadcast %v; want %d and broadcast", cfg.Mempool.MaxTxBytes, cfg.Mempool.Broadcast, maxTxBytes)
	}
}
