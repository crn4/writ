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
	return &guard{Device: d, f: f, back: make([][]byte, 1)}, d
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
	g.own.Store(&own{v6: addr(1), v4: [4]byte{100, 64, 0, 9}, has4: true})
	in := [][]byte{tcp6(addr(2), addr(1), 5000, 22)}
	d.in = [][]byte{tcp6(addr(1), addr(2), 22, 5000)}
	bufs, sizes := [][]byte{make([]byte, 1500)}, make([]int, 1)
	b.ReportAllocs()
	for b.Loop() {
		g.Write(in, 0)
		g.Read(bufs, sizes, 0)
	}
}

func TestGuardReflectsTheNodesOwnAddress(t *testing.T) {
	g, d := guarded(t)
	v4 := make([]byte, 40)
	v4[0], v4[9] = 0x45, tcp
	copy(v4[12:16], []byte{100, 64, 0, 9})
	copy(v4[16:20], []byte{100, 64, 0, 9})
	other4 := append([]byte(nil), v4...)
	copy(other4[16:20], []byte{100, 64, 0, 8})
	bufs, sizes := [][]byte{make([]byte, 1500)}, make([]int, 1)
	for _, c := range []struct {
		name      string
		own       *own
		pkt       []byte
		reflected bool
	}{
		{"to its own IPv6 address", &own{v6: addr(1)}, tcp6(addr(1), addr(1), 4000, 53), true},
		{"to its own IPv4 address", &own{v6: addr(1), v4: [4]byte{100, 64, 0, 9}, has4: true}, v4, true},
		{"IPv4 without an own IPv4 address", &own{v6: addr(1), v4: [4]byte{100, 64, 0, 9}}, v4, false},
		{"from a peer to its own address", &own{v6: addr(1)}, tcp6(addr(2), addr(1), 4000, 53), true},
		{"from its own address to a peer", &own{v6: addr(1)}, tcp6(addr(1), addr(2), 53, 4000), false},
		{"to a peer", &own{v6: addr(1), v4: [4]byte{100, 64, 0, 9}, has4: true}, other4, false},
		{"before a plan", nil, tcp6(addr(1), addr(1), 4000, 53), false},
	} {
		g.own.Store(c.own)
		d.in, d.written = [][]byte{c.pkt}, 0
		n, _ := g.Read(bufs, sizes, 16)
		if got := d.written == 1 && sizes[0] == 0; got != c.reflected || n != 1 {
			t.Errorf("%s: written %d, size %d", c.name, d.written, sizes[0])
		}
	}
	g.own.Store(&own{v6: addr(1)})
	d.in = [][]byte{tcp6(addr(1), addr(1), 4000, 53)}
	if a := testing.AllocsPerRun(100, func() { g.Read(bufs, sizes, 16) }); a != 0 {
		t.Fatalf("%v allocations per reflected packet", a)
	}
}
