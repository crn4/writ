package follow

import (
	"runtime"
	"testing"
	"time"
)

const heapBudget = 10 << 20

func TestPinnedHeapAfterAThousandOps(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a chain of a thousand operations")
	}
	c := newTestChain(t, 1)
	for i := 1; i <= 3000; i++ {
		if i%3 == 0 {
			c.nextIn(blockTime, c.grant())
			continue
		}
		c.nextIn(blockTime)
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	l := c.ledger()
	p, err := NewPinned(l, c.trust(c.top-5), []Through{&source{c: c, max: pageBlocks}}, c.now, trust, drift)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := c.fresh(t, p, c.top); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	runtime.GC()
	runtime.ReadMemStats(&after)
	grown := int64(after.HeapInuse) - int64(before.HeapInuse)
	t.Logf("a thousand operations replayed in %v; the heap grew by %d KiB (in use %d KiB)", took, grown>>10, after.HeapInuse>>10)
	if l.Height() != uint64(c.top) || grown > heapBudget {
		t.Fatalf("height %d of %d, heap grew by %d bytes", l.Height(), c.top, grown)
	}
	runtime.KeepAlive(p)
}
