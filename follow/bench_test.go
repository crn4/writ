package follow

import (
	"testing"
	"time"
)

func BenchmarkTick(b *testing.B) {
	c := newTestChain(b, 4)
	c.next(c.grant())
	c.quiet(b.N + 1)
	top := c.top
	l := c.ledger()
	if err := l.ApplyAt(1, c.txs[1], uint64(c.headers[1].Time.Unix())); err != nil {
		b.Fatal(err)
	}
	h, ok := c.head(1).Hash()
	if !ok {
		b.Fatal("no hash")
	}
	p, err := NewPinned(l, Trust{Height: 1, Hash: h}, []Through{&source{c: c}}, func() time.Time { return c.headers[top].Time }, trust, drift)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		if ok, err := p.Climb(ctx, int64(i)+2); !ok || err != nil {
			b.Fatal(err)
		}
	}
}
