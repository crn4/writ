package reflex

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/crn4/writ/probe"
	"golang.zx2c4.com/wireguard/conn"
)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

type reply func(n *probe.Nonce, from netip.AddrPort) []byte

func honest(n *probe.Nonce, from netip.AddrPort) []byte { return probe.AppendAnswer(nil, n, from) }

func reflector(t *testing.T, r reply) netip.AddrPort {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 128)
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			if nonce, ok := probe.ParseRequest(buf[:n]); ok {
				c.WriteToUDPAddrPort(r(&nonce, from), from)
			}
		}
	}()
	return c.LocalAddr().(*net.UDPAddr).AddrPort()
}

type opened struct {
	b    *Bind
	port uint16
	got  chan []byte
	from chan string
}

func open(t *testing.T) *opened {
	t.Helper()
	return openMax(t, 2048)
}

func openMax(t *testing.T, max int) *opened {
	t.Helper()
	b := NewBind(conn.NewStdNetBind(), max)
	fns, port, err := b.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	o := &opened{b: b, port: port, got: make(chan []byte, 16), from: make(chan string, 16)}
	for _, f := range fns {
		go func() {
			n := b.BatchSize()
			bufs, sizes, eps := make([][]byte, n), make([]int, n), make([]conn.Endpoint, n)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			for {
				k, err := f(bufs, sizes, eps)
				if err != nil {
					return
				}
				for i := range k {
					o.got <- append([]byte(nil), bufs[i][:sizes[i]]...)
					select {
					case o.from <- eps[i].DstToString():
					default:
					}
				}
			}
		}()
	}
	return o
}

func TestProbe(t *testing.T) {
	o := open(t)
	self := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), o.port)
	anchors := []netip.AddrPort{reflector(t, honest), reflector(t, honest)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := o.b.Probe(ctx, anchors)
	if err != nil {
		t.Fatal(err)
	}
	for i, g := range got {
		if g != self {
			t.Fatalf("anchor %d saw %v, want %v", i, g, self)
		}
	}
	if a, sym := Classify(got); a != self || sym {
		t.Fatalf("classified %v %v", a, sym)
	}
	select {
	case m := <-o.got:
		t.Fatalf("an answer reached WireGuard: %x", m)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestProbeRefusesForeignAnswers(t *testing.T) {
	o := open(t)
	lie := ap("203.0.113.1:1")
	wrongNonce := reflector(t, func(n *probe.Nonce, from netip.AddrPort) []byte {
		m := *n
		m[0] ^= 1
		return probe.AppendAnswer(nil, &m, lie)
	})
	good := reflector(t, honest)
	other := reflector(t, func(n *probe.Nonce, from netip.AddrPort) []byte {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err == nil {
			c.WriteToUDPAddrPort(probe.AppendAnswer(nil, n, lie), from)
			c.Close()
		}
		return nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	got, _ := o.b.Probe(ctx, []netip.AddrPort{wrongNonce, good, other})
	if got[0].IsValid() || got[2].IsValid() || got[1].Port() != o.port {
		t.Fatalf("results %v", got)
	}
	if a, _ := Classify(got); a != got[1] {
		t.Fatalf("classified %v", a)
	}
}

func TestProbeTimesOut(t *testing.T) {
	o := open(t)
	silent := reflector(t, func(*probe.Nonce, netip.AddrPort) []byte { return nil })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	got, _ := o.b.Probe(ctx, []netip.AddrPort{silent})
	if got[0].IsValid() || time.Since(start) > 2*time.Second {
		t.Fatalf("silent anchor %v after %v", got, time.Since(start))
	}
}

func TestPassesOnlyWireGuard(t *testing.T) {
	o := open(t)
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), o.port)
	n := probe.Nonce{4}
	msgs := [][]byte{{1, 0, 0, 0, 9}, probe.AppendAnswer(nil, &n, to), probe.AppendRequest(nil, &n), {4, 0, 0, 0, 7}}
	for _, m := range msgs {
		c.WriteToUDPAddrPort(m, to)
	}
	for _, want := range [][]byte{msgs[0], msgs[3]} {
		select {
		case m := <-o.got:
			if string(m) != string(want) {
				t.Fatalf("got %x, want %x", m, want)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%x not delivered", want)
		}
	}
}

func frames(msgs ...[]byte) ([][]byte, []int, []conn.Endpoint) {
	bufs, sizes, eps := make([][]byte, len(msgs)), make([]int, len(msgs)), make([]conn.Endpoint, len(msgs))
	for i, m := range msgs {
		bufs[i] = make([]byte, 2048)
		sizes[i] = copy(bufs[i], m)
		eps[i] = &conn.StdNetEndpoint{AddrPort: ap("192.0.2.1:9")}
	}
	return bufs, sizes, eps
}

func TestWrapCompacts(t *testing.T) {
	b := NewBind(nil, 2048)
	n := probe.Nonce{2}
	ans := probe.AppendAnswer(nil, &n, ap("192.0.2.1:9"))
	a, c := []byte{1, 0, 0, 0, 1}, []byte{4, 0, 0, 0, 3, 3}
	src, srcSizes, srcEps := frames(ans, a, ans, c, ans)
	f := b.wrap(func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for i := range src {
			sizes[i] = copy(bufs[i], src[i][:srcSizes[i]])
			eps[i] = srcEps[i]
		}
		return len(src), nil
	})
	bufs, sizes, eps := frames(nil, nil, nil, nil, nil)
	k, _ := f(bufs, sizes, eps)
	if k != 2 || string(bufs[0][:sizes[0]]) != string(a) || string(bufs[1][:sizes[1]]) != string(c) || eps[0] != srcEps[1] || eps[1] != srcEps[3] {
		t.Fatalf("compacted %d: %x %x", k, bufs[0][:sizes[0]], bufs[1][:sizes[1]])
	}
}

func TestWrapSkipsEmptyRecordsWithoutEndpoint(t *testing.T) {
	a, c := []byte{1, 0, 0, 0, 1}, []byte{4, 0, 0, 0, 3, 3}
	for _, tc := range []struct {
		name  string
		empty []bool
	}{
		{"first", []bool{true, false, false}},
		{"middle", []bool{false, true, false}},
		{"last", []bool{false, false, true}},
		{"every other", []bool{true, false, true, false, true}},
		{"only", []bool{true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBind(nil, 2048)
			b.waiting.Store(true)
			b.exchanging.Store(1)
			b.pending = []pending{{nonce: probe.Nonce{2}, anchor: ap("192.0.2.1:9")}}
			msgs, want := make([][]byte, len(tc.empty)), [][]byte{}
			for i, e := range tc.empty {
				if !e {
					msgs[i] = [][]byte{a, c}[len(want)%2]
					want = append(want, msgs[i])
				}
			}
			src, srcSizes, srcEps := frames(msgs...)
			for i, e := range tc.empty {
				if e {
					srcEps[i] = nil
				}
			}
			f := b.wrap(func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
				for i := range src {
					sizes[i] = copy(bufs[i], src[i][:srcSizes[i]])
					eps[i] = srcEps[i]
				}
				return len(src), nil
			})
			bufs, sizes, eps := frames(msgs...)
			k, err := f(bufs, sizes, eps)
			if err != nil || k != len(want) {
				t.Fatalf("kept %d records, want %d: %v", k, len(want), err)
			}
			j := 0
			for i, e := range tc.empty {
				if e {
					continue
				}
				if string(bufs[j][:sizes[j]]) != string(want[j]) || eps[j] != srcEps[i] {
					t.Fatalf("record %d: %x from %v, want %x from %v", j, bufs[j][:sizes[j]], eps[j], want[j], srcEps[i])
				}
				j++
			}
		})
	}
}

func TestWrapNoAllocs(t *testing.T) {
	b := NewBind(nil, 2048)
	n := probe.Nonce{2}
	b.pending = []pending{{nonce: n, anchor: ap("192.0.2.1:9")}}
	ans := probe.AppendAnswer(nil, &n, ap("198.51.100.1:5"))
	msgs := make([][]byte, 0, 128)
	for i := range 127 {
		msgs = append(msgs, []byte{4, 0, 0, 0, byte(i)})
	}
	msgs = append(msgs, ans)
	bufs, sizes, eps := frames(msgs...)
	f := b.wrap(func(_ [][]byte, s []int, _ []conn.Endpoint) (int, error) {
		copy(s, sizes)
		return len(bufs), nil
	})
	s := make([]int, len(sizes))
	if a := testing.AllocsPerRun(100, func() { f(bufs, s, eps) }); a != 0 {
		t.Fatalf("%v allocations per batch", a)
	}
}

func TestClassify(t *testing.T) {
	x, y := ap("203.0.113.5:4000"), ap("203.0.113.5:4001")
	z := ap("198.51.100.2:4000")
	var none netip.AddrPort
	for _, c := range []struct {
		name string
		got  []netip.AddrPort
		want netip.AddrPort
		sym  bool
	}{
		{"none", []netip.AddrPort{none, none}, none, false},
		{"one", []netip.AddrPort{x, none}, x, false},
		{"agree", []netip.AddrPort{x, x, none}, x, false},
		{"ports differ", []netip.AddrPort{x, y}, none, true},
		{"one port differs among more", []netip.AddrPort{x, x, y}, x, false},
		{"no port in a majority", []netip.AddrPort{x, y, ap("203.0.113.5:4002")}, none, true},
		{"liar against two", []netip.AddrPort{x, y, x, none}, x, false},
		{"addresses split", []netip.AddrPort{x, z}, none, false},
		{"majority", []netip.AddrPort{x, x, z}, x, false},
	} {
		a, sym := Classify(c.got)
		if a != c.want || sym != c.sym {
			t.Errorf("%s: %v %v, want %v %v", c.name, a, sym, c.want, c.sym)
		}
	}
}

func BenchmarkWrap(b *testing.B) {
	bd := NewBind(nil, 2048)
	msgs := make([][]byte, 128)
	for i := range msgs {
		msgs[i] = make([]byte, 1420)
		msgs[i][0] = 4
	}
	bufs, sizes, eps := frames(msgs...)
	f := bd.wrap(func(_ [][]byte, _ []int, _ []conn.Endpoint) (int, error) { return len(bufs), nil })
	b.ReportAllocs()
	for b.Loop() {
		f(bufs, sizes, eps)
	}
}

func TestFirstAnswerWins(t *testing.T) {
	b := NewBind(nil, 2048)
	n := probe.Nonce{6}
	anchor := ap("192.0.2.1:9")
	b.pending, b.left, b.done = []pending{{nonce: n, anchor: anchor}, {nonce: probe.Nonce{7}, anchor: ap("192.0.2.2:9")}}, 2, make(chan struct{})
	ep := &conn.StdNetEndpoint{AddrPort: netip.AddrPortFrom(netip.AddrFrom16(anchor.Addr().As16()), anchor.Port())}
	first, second := ap("198.51.100.1:1"), ap("198.51.100.2:2")
	b.answer(probe.AppendAnswer(nil, &n, first), ep)
	b.answer(probe.AppendAnswer(nil, &n, second), ep)
	if b.pending[0].got != first || b.left != 1 {
		t.Fatalf("got %v, %d left", b.pending[0].got, b.left)
	}
}

func TestProbeMappedAnchor(t *testing.T) {
	o := open(t)
	r := reflector(t, honest)
	mapped := netip.AddrPortFrom(netip.AddrFrom16(r.Addr().As16()), r.Port())
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := o.b.Probe(ctx, []netip.AddrPort{mapped})
	if err != nil || got[0].Port() != o.port {
		t.Fatalf("mapped anchor %v %v", got, err)
	}
}

type broken struct{ conn.Bind }

func (broken) ParseEndpoint(s string) (conn.Endpoint, error) {
	a, err := netip.ParseAddrPort(s)
	return &conn.StdNetEndpoint{AddrPort: a}, err
}

func (broken) Send([][]byte, conn.Endpoint) error { return net.ErrClosed }

func TestProbeSendFails(t *testing.T) {
	b := NewBind(broken{}, 2048)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	got, err := b.Probe(ctx, []netip.AddrPort{ap("192.0.2.1:9"), ap("192.0.2.2:9")})
	if err == nil || got[0].IsValid() || got[1].IsValid() || time.Since(start) > time.Second {
		t.Fatalf("%v %v after %v", got, err, time.Since(start))
	}
	if got, err := b.Probe(ctx, nil); got != nil || err != nil {
		t.Fatalf("no anchors: %v %v", got, err)
	}
}
