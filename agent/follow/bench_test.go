package follow

import "testing"

func BenchmarkTick(b *testing.B) {
	c := newTestChain(b, 4)
	c.next(c.grant())
	c.quiet(b.N + 1)
	top := c.top
	c.top = 1
	l := c.ledger()
	f := c.follower(l, &source{c: c})
	if ok, err := f.Step(ctx); !ok || err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		c.top++
		if ok, err := f.Step(ctx); !ok || err != nil {
			b.Fatal(err)
		}
	}
	if c.top > top {
		b.Fatal("past the chain")
	}
}
