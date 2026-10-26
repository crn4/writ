package follow

import (
	"testing"
	"time"
)

func BenchmarkStep(b *testing.B) {
	c := makeChain(b, 2*b.N+2)
	l := openLedger(b)
	f := New(l, c, []Source{&source{c: c}}, time.Now)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if ok, err := f.Step(ctx); !ok || err != nil {
			b.Fatal(err)
		}
	}
}
