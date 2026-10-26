package tunnel

import (
	"os"
	"testing"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"golang.zx2c4.com/wireguard/tun"
)

type fakeTUN struct {
	in      [][]byte
	written int
}

func (d *fakeTUN) File() *os.File { return nil }

func (d *fakeTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for i, p := range d.in {
		sizes[i] = copy(bufs[i][offset:], p)
	}
	return len(d.in), nil
}

func (d *fakeTUN) Write(bufs [][]byte, offset int) (int, error) {
	d.written += len(bufs)
	return len(bufs), nil
}

func (d *fakeTUN) MTU() (int, error)        { return 1280, nil }
func (d *fakeTUN) Name() (string, error)    { return "fake", nil }
func (d *fakeTUN) Events() <-chan tun.Event { return nil }
func (d *fakeTUN) Close() error             { return nil }
func (d *fakeTUN) BatchSize() int           { return 1 }

func tcp6(src, dst [16]byte, sport, dport uint16) []byte {
	b := make([]byte, 60)
	b[0] = 0x60
	b[5] = 20
	b[6] = tcp
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])
	b[40], b[41], b[42], b[43] = byte(sport>>8), byte(sport), byte(dport>>8), byte(dport)
	return b
}

func guarded(t testing.TB) (*guard, *fakeTUN) {
	start := time.Now()
	f, err := filter.New(filterConfig(), func() int64 { return int64(time.Since(start)) })
	if err != nil {
		t.Fatal(err)
	}
	c := &dataplane.Config{Self: 1, IPv6: addr(1), Peers: []dataplane.Peer{{Node: 2, IPv6: addr(2)}}}
	c.Index()
	f.Swap(&filter.View{Policy: policy{{2, 1, tcp, 22}: true}, Peers: c, Self: 1, Addrs: [][16]byte{addr(1)}})
	d := &fakeTUN{}
	return &guard{Device: d, f: f}, d
}

func TestGuard(t *testing.T) {
	g, d := guarded(t)
	const off = 16
	frame := func(p []byte) []byte { return append(make([]byte, off), p...) }
	n, _ := g.Write([][]byte{frame(tcp6(addr(2), addr(1), 5000, 23)), frame(tcp6(addr(2), addr(1), 5000, 22)), frame(tcp6(addr(3), addr(1), 5000, 22))}, off)
	if n != 1 || d.written != 1 {
		t.Fatalf("delivered %d, written %d, want 1", n, d.written)
	}
	d.in = [][]byte{tcp6(addr(1), addr(2), 22, 5000), tcp6(addr(1), addr(2), 22, 5001)}
	bufs, sizes := [][]byte{make([]byte, 1500), make([]byte, 1500)}, make([]int, 2)
	if n, _ := g.Read(bufs, sizes, off); n != 2 || sizes[0] != 60 || sizes[1] != 0 {
		t.Fatalf("read %d, sizes %v: want the reply only", n, sizes)
	}
}

func TestGuardDoesNotAllocate(t *testing.T) {
	g, d := guarded(t)
	in := [][]byte{tcp6(addr(2), addr(1), 5000, 22)}
	d.in = [][]byte{tcp6(addr(1), addr(2), 22, 5000)}
	bufs, sizes := [][]byte{make([]byte, 1500)}, make([]int, 1)
	if n := testing.AllocsPerRun(100, func() {
		g.Write(in, 0)
		g.Read(bufs, sizes, 0)
	}); n != 0 {
		t.Fatalf("%v allocations per packet", n)
	}
}

func BenchmarkGuard(b *testing.B) {
	g, d := guarded(b)
	in := [][]byte{tcp6(addr(2), addr(1), 5000, 22)}
	d.in = [][]byte{tcp6(addr(1), addr(2), 22, 5000)}
	bufs, sizes := [][]byte{make([]byte, 1500)}, make([]int, 1)
	b.ReportAllocs()
	for b.Loop() {
		g.Write(in, 0)
		g.Read(bufs, sizes, 0)
	}
}
