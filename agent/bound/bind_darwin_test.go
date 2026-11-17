package bound

import (
	"net"
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

func TestBindRoundTripAndRebind(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	var ifc Interfaces
	ifc.Set(lo.Index, lo.Index)
	b := NewBind(&ifc, 1<<20, 1024)
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	if port == 0 || len(fns) != 2 {
		t.Fatalf("port %d, %d receivers", port, len(fns))
	}
	to, _ := b.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
	if err := b.Send([][]byte{[]byte("hello")}, to); err != nil {
		t.Fatal(err)
	}
	bufs, sizes, eps := [][]byte{make([]byte, 64)}, make([]int, 1), make([]conn.Endpoint, 1)
	n, err := fns[0](bufs, sizes, eps)
	if err != nil || n != 1 || string(bufs[0][:sizes[0]]) != "hello" || eps[0].DstIP() != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("received %d %q %v", n, bufs[0][:sizes[0]], err)
	}
	away, _ := b.ParseEndpoint("192.0.2.1:9")
	if err := b.Send([][]byte{[]byte("x")}, away); err == nil {
		t.Fatal("a socket bound to lo0 reached an outside address")
	}
	ifc.Set(0, 0)
	if err := b.Rebind(); err != nil {
		t.Fatal(err)
	}
	if err := b.Send([][]byte{[]byte("hello")}, to); err != nil {
		t.Fatal(err)
	}
}

func TestControlPicksTheFamily(t *testing.T) {
	lo, _ := net.InterfaceByName("lo0")
	var ifc Interfaces
	ifc.Set(lo.Index, 0)
	d := net.Dialer{Control: ifc.Control}
	if c, err := d.Dial("udp4", "192.0.2.1:9"); err == nil {
		c.Close()
		t.Fatal("a dialer bound to lo0 reached an outside address")
	}
	ifc.Set(0, lo.Index)
	c, err := d.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		t.Fatalf("the v6 index bound a v4 socket: %v", err)
	}
	c.Close()
}

func TestReceiveDoesNotAllocate(t *testing.T) {
	var ifc Interfaces
	b := NewBind(&ifc, 1<<20, 1024)
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	to, _ := b.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
	bufs, sizes, eps := [][]byte{make([]byte, 64)}, make([]int, 1), make([]conn.Endpoint, 1)
	msg := [][]byte{[]byte("x")}
	b.Send(msg, to)
	fns[0](bufs, sizes, eps)
	first := eps[0]
	allocs := testing.AllocsPerRun(200, func() {
		b.Send(msg, to)
		fns[0](bufs, sizes, eps)
	})
	if allocs != 0 || eps[0] != first {
		t.Fatalf("%v allocations per packet, endpoint reused: %v", allocs, eps[0] == first)
	}
}

func BenchmarkReceive(b *testing.B) {
	var ifc Interfaces
	bd := NewBind(&ifc, 1<<20, 1024)
	fns, port, err := bd.Open(0)
	if err != nil {
		b.Fatal(err)
	}
	defer bd.Close()
	to, _ := bd.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
	bufs, sizes, eps := [][]byte{make([]byte, 1500)}, make([]int, 1), make([]conn.Endpoint, 1)
	msg := [][]byte{make([]byte, 1280)}
	b.ReportAllocs()
	for b.Loop() {
		bd.Send(msg, to)
		fns[0](bufs, sizes, eps)
	}
}

func BenchmarkReceiveStd(b *testing.B) {
	bd := conn.NewStdNetBind()
	fns, port, err := bd.Open(0)
	if err != nil {
		b.Fatal(err)
	}
	defer bd.Close()
	to, _ := bd.ParseEndpoint(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String())
	bufs, sizes, eps := [][]byte{make([]byte, 1500)}, make([]int, 1), make([]conn.Endpoint, 1)
	msg := [][]byte{make([]byte, 1280)}
	b.ReportAllocs()
	for b.Loop() {
		bd.Send(msg, to)
		fns[0](bufs, sizes, eps)
	}
}

func TestEndpointsSharingASetDoNotAllocate(t *testing.T) {
	if race {
		t.Skip("the race detector allocates on its own")
	}
	var ifc Interfaces
	b := NewBind(&ifc, 1<<20, ways)
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	to := net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port))
	var senders []*net.UDPConn
	for range 2 {
		c, err := net.DialUDP("udp4", nil, to)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		senders = append(senders, c)
	}
	bufs, sizes, eps := [][]byte{make([]byte, 64)}, make([]int, 1), make([]conn.Endpoint, 1)
	round := func() {
		for _, c := range senders {
			c.Write([]byte("x"))
			fns[0](bufs, sizes, eps)
		}
	}
	round()
	if a := testing.AllocsPerRun(100, round); a != 0 {
		t.Fatalf("%v allocations per round: two peers in one set evict each other", a)
	}
}
