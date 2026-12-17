package limit

import (
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	callsTotal  = 256
	callsPer    = 4
	callsBurst  = 16
	callsShared = 64
	boundary    = callsTotal / callsPer
)

func newCalls() *Sources {
	return NewCalls(callsTotal, callsPer, callsBurst, callsShared, time.Second, time.Minute)
}

func sourceN(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
}

func takeAll(l *Sources, src netip.Addr) int {
	n := 0
	for l.Take(src) {
		n++
	}
	return n
}

func checkShares(t *testing.T, l *Sources, held map[netip.Addr]int) {
	t.Helper()
	open, extra := 0, 0
	for _, n := range held {
		open += n
		extra += max(0, n-l.perSource)
	}
	for src, n := range l.bySource {
		if n < 1 || held[src] != n {
			t.Fatalf("%v holds %d, the pool counts %d", src, held[src], n)
		}
	}
	if len(l.bySource) != len(held) || l.open != open || l.extra != extra || l.open > l.total+l.shared || l.extra > l.shared {
		t.Fatalf("open %d extra %d sources %d, want open %d extra %d sources %d", l.open, l.extra, len(l.bySource), open, extra, len(held))
	}
}

func TestBurstKeepsTheBoundaryOf64Sources(t *testing.T) {
	for _, c := range []struct {
		name  string
		order func(sources []netip.Addr, l *Sources)
	}{
		{"each source takes all it can in turn", func(sources []netip.Addr, l *Sources) {
			for _, src := range sources {
				takeAll(l, src)
			}
		}},
		{"in turn, backwards", func(sources []netip.Addr, l *Sources) {
			for i := len(sources) - 1; i >= 0; i-- {
				takeAll(l, sources[i])
			}
		}},
		{"one place each round", func(sources []netip.Addr, l *Sources) {
			for took := true; took; {
				took = false
				for _, src := range sources {
					took = l.Take(src) || took
				}
			}
		}},
		{"at random", func(sources []netip.Addr, l *Sources) {
			r := rand.New(rand.NewPCG(1, 2))
			for range 100000 {
				l.Take(sources[r.IntN(len(sources))])
			}
			for _, src := range sources {
				takeAll(l, src)
			}
		}},
	} {
		l := newCalls()
		sources := make([]netip.Addr, boundary-1)
		for i := range sources {
			sources[i] = sourceN(i)
		}
		c.order(sources, l)
		if l.open != (boundary-1)*callsPer+callsShared || l.extra != callsShared {
			t.Fatalf("%s: 63 sources hold %d places, %d of the reserve", c.name, l.open, l.extra)
		}
		if got := takeAll(l, sourceN(1000)); got != callsPer {
			t.Fatalf("%s: a 64th source got %d places, want %d", c.name, got, callsPer)
		}
	}
}

func TestBurstSharesStayCounted(t *testing.T) {
	for _, seed := range []uint64{1, 2, 3, 4} {
		r := rand.New(rand.NewPCG(seed, 79))
		l := newCalls()
		held := map[netip.Addr]int{}
		for range 40000 {
			src := sourceN(r.IntN(80))
			if held[src] > 0 && r.IntN(3) == 0 {
				l.Release(src)
				if held[src]--; held[src] == 0 {
					delete(held, src)
				}
			} else {
				open := 0
				for _, n := range held {
					open += n
				}
				extra := 0
				for _, n := range held {
					extra += max(0, n-callsPer)
				}
				n := held[src]
				want := open < callsTotal+callsShared && (n < callsPer || n < callsBurst && extra < callsShared)
				if got := l.Take(src); got != want {
					t.Fatalf("seed %d: a source with %d of %d open (%d of the reserve) admitted %v, want %v", seed, n, open, extra, got, want)
				}
				if want {
					held[src]++
				}
			}
			checkShares(t, l, held)
		}
	}
}

func TestBurstBehindOneAddress(t *testing.T) {
	l := newCalls()
	nat := sourceN(0)
	if got := takeAll(l, nat); got != callsBurst {
		t.Fatalf("one source on an empty pool got %d, want %d", got, callsBurst)
	}
	l = newCalls()
	for i := 1; l.extra < callsShared; i++ {
		takeAll(l, sourceN(i))
	}
	if got := takeAll(l, nat); got != callsPer {
		t.Fatalf("with the reserve taken a source got %d, want %d", got, callsPer)
	}
}

func TestBurstReturnsToTheReserve(t *testing.T) {
	l := newCalls()
	a, b := sourceN(1), sourceN(2)
	if got := takeAll(l, a); got != callsBurst {
		t.Fatalf("first source got %d", got)
	}
	for range callsBurst {
		l.Release(a)
	}
	if l.open != 0 || l.extra != 0 || len(l.bySource) != 0 {
		t.Fatalf("after release: open %d extra %d sources %d", l.open, l.extra, len(l.bySource))
	}
	if got := takeAll(l, b); got != callsBurst {
		t.Fatalf("second source got %d", got)
	}
}

func TestHardPoolsHaveNoBurst(t *testing.T) {
	for _, l := range []*Sources{New(callsTotal, callsPer), NewRequests(callsTotal, callsPer, time.Second, time.Minute), newCalls().bodies} {
		if got := takeAll(l, sourceN(1)); got != callsPer {
			t.Fatalf("a hard pool let one source take %d", got)
		}
	}
}

func TestLargeBodiesHaveNoBurstNorReserve(t *testing.T) {
	for _, c := range []struct {
		name    string
		sources int
		last    netip.Addr
	}{
		{"a fifth large body from one source", 1, sourceN(0)},
		{"a large body from a 65th source", boundary, sourceN(1000)},
	} {
		l := newCalls()
		hold, entered := make(chan struct{}), make(chan struct{}, callsTotal+callsShared)
		h := l.Read(1<<20, func(http.ResponseWriter, *http.Request) {
			entered <- struct{}{}
			<-hold
		})
		ask := func(src netip.Addr) chan int {
			done := make(chan int, 1)
			go func() {
				r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", LargeBody+1)))
				r.RemoteAddr = netip.AddrPortFrom(src, 1).String()
				rec := httptest.NewRecorder()
				h(deadlines{rec}, r)
				done <- rec.Code
			}()
			return done
		}
		var admitted []chan int
		for i := range c.sources * callsPer {
			done := ask(sourceN(i / callsPer))
			select {
			case <-entered:
				admitted = append(admitted, done)
			case code := <-done:
				t.Fatalf("%s: large body %d refused: %d", c.name, i+1, code)
			case <-time.After(5 * time.Second):
				t.Fatalf("%s: no answer", c.name)
			}
		}
		select {
		case code := <-ask(c.last):
			if code != http.StatusTooManyRequests {
				t.Fatalf("%s: %d", c.name, code)
			}
		case <-entered:
			t.Fatalf("%s: let through while the call reserve is free", c.name)
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no answer", c.name)
		}
		l.bodies.mu.Lock()
		open := l.bodies.open
		l.bodies.mu.Unlock()
		if open != c.sources*callsPer {
			t.Fatalf("%s: %d body places held, want %d", c.name, open, c.sources*callsPer)
		}
		if got := takeAll(l, c.last); got != callsBurst {
			t.Fatalf("%s: the refused source got %d call places", c.name, got)
		}
		close(hold)
		for _, done := range admitted {
			<-done
		}
		l.bodies.mu.Lock()
		open = l.bodies.open
		l.bodies.mu.Unlock()
		if open != 0 {
			t.Fatalf("%s: %d body places held after the answers", c.name, open)
		}
	}
}
