package anchor

import (
	"fmt"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/fold"
)

func grants(w *testNet, n int) [][]byte {
	txs := make([][]byte, n)
	for i := range n {
		k := key(w.t, fmt.Sprintf("subject %d", i))
		txs[i] = w.grant(&k, uint64(i+1))
	}
	return txs
}

func BenchmarkFinalizeBlock100(b *testing.B) {
	w := newNet(b, 4)
	txs := grants(w, 100)
	at := time.Unix(start+10, 0)
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		cache, _ := fold.NewSigCache(fold.Ed25519P256{}, 16)
		w.app = newApp(b, b.TempDir(), cache)
		if _, err := w.app.InitChain(ctx, w.initRequest()); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		res, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: txs, Time: at, Height: 1})
		if err != nil || !res.TxResults[99].IsOK() {
			b.Fatal(err)
		}
	}
}

func BenchmarkChainFinalize100(b *testing.B) {
	w := newNet(b, 4)
	txs := grants(w, 100)
	errs := make([]error, len(txs))
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		s, err := w.g.State()
		if err != nil {
			b.Fatal(err)
		}
		cache, _ := fold.NewSigCache(fold.Ed25519P256{}, 16)
		c := fold.NewChain(s, cache, start)
		b.StartTimer()
		if _, err := c.Finalize(txs, start+10, errs); err != nil || errs[99] != nil {
			b.Fatal(err, errs[99])
		}
	}
}

func BenchmarkSnapshot100(b *testing.B) {
	w := newNet(b, 4)
	w.app.cfg.SnapshotOps = 1 << 20
	w.block(grants(w, 100)...)
	b.ReportAllocs()
	for b.Loop() {
		if err := w.app.writeSnapshot(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLoad100(b *testing.B) {
	w := newNet(b, 4)
	w.app.cfg.SnapshotOps = 1 << 20
	w.block(grants(w, 100)...)
	if err := w.app.writeSnapshot(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if a, err := New(fold.Ed25519P256{}, w.app.cfg); err != nil || a.height != 1 {
			b.Fatal(err)
		}
	}
}
