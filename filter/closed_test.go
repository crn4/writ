package filter

import (
	"slices"
	"testing"
	"time"

	"github.com/crn4/writ/state"
)

const closedIdle = 2 * time.Minute

func segment(sport, dport uint16, flags uint8) []byte {
	l4 := ports(sport, dport)
	l4[13] = flags
	return l4
}

func newClosing(t testing.TB, capacity, perPeer int, closed time.Duration) (*Filter, *int64) {
	clock := new(int64)
	return newClosingAt(t, capacity, perPeer, closed, clock), clock
}

func newClosingAt(t testing.TB, capacity, perPeer int, closed time.Duration, clock *int64) *Filter {
	t.Helper()
	f, err := New(Config{Capacity: capacity, PerPeer: perPeer, IdleTCP: time.Hour, IdleTCPClosed: closed, IdleUDP: time.Minute, IdleICMP: time.Second,
		Fragments: 64, FragPeer: 8, FragIdle: 5 * time.Second},
		func() int64 { return *clock })
	if err != nil {
		t.Fatal(err)
	}
	return f
}

type tcpKind struct {
	name   string
	view   func() *View
	opener func(f *Filter, sport uint16, flags uint8) bool
	other  func(f *Filter, sport uint16, flags uint8) bool
}

func tcpKinds() []tcpKind {
	lan, target := ip("10.1.1.1"), ip("10.1.1.1")
	return []tcpKind{
		{"a flow the peer opened", func() *View { return view(policy{{1, me, protoTCP, 22}: true}) },
			func(f *Filter, sport uint16, flags uint8) bool {
				return f.Received(ip6(addr(1), addr(me), protoTCP, segment(sport, 22, flags)))
			},
			func(f *Filter, sport uint16, flags uint8) bool {
				return f.Outbound(ip6(addr(me), addr(1), protoTCP, segment(22, sport, flags)))
			}},
		{"a flow this node opened", func() *View { return view(policy{{me, 2, protoTCP, 443}: true}) },
			func(f *Filter, sport uint16, flags uint8) bool {
				return f.Outbound(ip4(v4(me), v4(2), protoTCP, segment(sport, 443, flags)))
			},
			func(f *Filter, sport uint16, flags uint8) bool {
				return f.Received(ip4(v4(2), v4(me), protoTCP, segment(443, sport, flags)))
			}},
		{"a forwarded flow", func() *View { return gatewayView(lanGrants(), "10.0.0.0/8") },
			func(f *Filter, sport uint16, flags uint8) bool {
				return f.Received(ip4(v4(1), lan, protoTCP, segment(sport, 443, flags)))
			},
			func(f *Filter, sport uint16, flags uint8) bool {
				return f.Outbound(ip4(lan, v4(1), protoTCP, segment(443, sport, flags)))
			}},
		{"a routed flow", func() *View { return clientView(clientGrants(), clientRoutes()...) },
			func(f *Filter, sport uint16, flags uint8) bool {
				return f.Outbound(ip4(v4(me), target, protoTCP, segment(sport, 443, flags)))
			},
			func(f *Filter, sport uint16, flags uint8) bool {
				return f.Received(ip4(target, v4(me), protoTCP, segment(443, sport, flags)))
			}},
	}
}

type step struct {
	opener bool
	flags  uint8
}

var (
	syn    = step{true, tcpSYN}
	synAck = step{false, tcpSYN | tcpACK}
	ack    = step{true, tcpACK}
)

func TestTCPClosed(t *testing.T) {
	handshake := []step{syn, synAck, ack}
	finOpener, finOther := step{true, tcpFIN | tcpACK}, step{false, tcpFIN | tcpACK}
	both := append(append([]step{}, handshake...), finOpener, finOther, ack)
	for _, c := range []struct {
		name   string
		steps  []step
		closed bool
	}{
		{"an open connection", handshake, false},
		{"one FIN from the opener", append(append([]step{}, handshake...), finOpener), false},
		{"one FIN from the other side", append(append([]step{}, handshake...), finOther), false},
		{"two FINs from the same side", append(append([]step{}, handshake...), finOpener, finOpener, step{true, tcpFIN}), false},
		{"a FIN each way", both, true},
		{"a FIN each way, the other side first", append(append([]step{}, handshake...), finOther, finOpener), true},
		{"a RST from the opener", append(append([]step{}, handshake...), step{true, tcpRST}), true},
		{"a RST from the other side", append(append([]step{}, handshake...), step{false, tcpRST | tcpACK}), true},
		{"a RST answering the SYN", []step{syn, {false, tcpRST | tcpACK}}, true},
		{"a flow opened by a RST", []step{{true, tcpRST}}, true},
		{"a flow opened by a FIN", []step{{true, tcpFIN}}, false},
		{"a new SYN from the opener after both FINs", append(append([]step{}, both...), syn), false},
		{"a new SYN from the opener after a RST", append(append([]step{}, handshake...), step{false, tcpRST}, syn), false},
		{"a SYN with ACK from the opener after both FINs", append(append([]step{}, both...), step{true, tcpSYN | tcpACK}), true},
		{"a SYN from the other side after both FINs", append(append([]step{}, both...), step{false, tcpSYN}), true},
		{"a SYN with RST from the opener", append(append([]step{}, handshake...), step{true, tcpSYN | tcpRST}), true},
		{"a SYN with FIN from the opener after the other side's FIN", append(append([]step{}, handshake...), finOther, step{true, tcpSYN | tcpFIN}), false},
		{"a flow opened by the opener's FIN, then the other side's FIN", []step{{true, tcpFIN}, {false, tcpFIN | tcpACK}}, true},
		{"a flow opened by the opener's FIN, then another from the opener", []step{{true, tcpFIN}, {true, tcpFIN | tcpACK}}, false},
		{"a SYN from the opener between the FINs", append(append([]step{}, handshake...), finOpener, syn, finOther), false},
	} {
		for _, k := range tcpKinds() {
			f, clock := newClosing(t, 256, 256, closedIdle)
			f.Swap(k.view())
			for i, s := range c.steps {
				send := k.other
				if s.opener {
					send = k.opener
				}
				if !send(f, 5000, s.flags) {
					t.Fatalf("%s, %s: step %d refused", c.name, k.name, i)
				}
			}
			*clock += int64(closedIdle)
			f.Sweep()
			if kept := f.Len() == 1; kept == c.closed {
				t.Errorf("%s, %s: kept %v after %v", c.name, k.name, kept, closedIdle)
			}
			if passed := k.other(f, 5000, tcpACK); passed == c.closed {
				t.Errorf("%s, %s: the other side's packet passed %v after the sweep", c.name, k.name, passed)
			}
		}
	}
}

func TestTCPClosedLivesOnlyByTheShortIdle(t *testing.T) {
	for _, k := range tcpKinds() {
		f, clock := newClosing(t, 256, 256, closedIdle)
		f.Swap(k.view())
		for _, s := range []step{syn, synAck, ack, {true, tcpFIN | tcpACK}, {false, tcpFIN | tcpACK}} {
			send := k.other
			if s.opener {
				send = k.opener
			}
			if !send(f, 5000, s.flags) {
				t.Fatalf("%s: refused", k.name)
			}
		}
		*clock += int64(time.Minute)
		if !k.other(f, 5000, tcpACK) {
			t.Fatalf("%s: a late ACK refused", k.name)
		}
		*clock += int64(closedIdle) - 1
		f.Sweep()
		if f.Len() != 1 {
			t.Fatalf("%s: a closed flow swept before its short idle since the last packet", k.name)
		}
		*clock++
		f.Sweep()
		if f.Len() != 0 {
			t.Fatalf("%s: a closed flow kept past its short idle", k.name)
		}

		f.Swap(k.view())
		if !k.opener(f, 6000, tcpSYN) || !k.other(f, 6000, tcpSYN|tcpACK) || !k.opener(f, 6000, tcpFIN|tcpACK) {
			t.Fatalf("%s: refused", k.name)
		}
		*clock += int64(30 * time.Minute)
		f.Sweep()
		if f.Len() != 1 || !k.other(f, 6000, tcpACK) {
			t.Fatalf("%s: a half-closed flow swept before idle_tcp", k.name)
		}
		*clock += int64(time.Hour)
		f.Sweep()
		if f.Len() != 0 {
			t.Fatalf("%s: a half-closed flow kept past idle_tcp", k.name)
		}
	}
}

func TestShortTCPSegment(t *testing.T) {
	f, _ := newFilter(t, 256)
	f.Swap(view(policy{{1, me, protoTCP, 22}: true, {1, me, protoUDP, 53}: true}))
	for _, c := range []struct {
		name string
		out  bool
		ok   bool
		pkt  []byte
	}{
		{"a segment without its whole header", false, false, ip6(addr(1), addr(me), protoTCP, segment(5000, 22, tcpSYN)[:19])},
		{"ports alone", false, false, ip4(v4(1), v4(me), protoTCP, segment(5000, 22, tcpSYN)[:4])},
		{"a whole header", false, true, ip6(addr(1), addr(me), protoTCP, segment(5000, 22, tcpSYN))},
		{"a short segment on that flow", false, false, ip6(addr(1), addr(me), protoTCP, segment(5000, 22, tcpRST)[:19])},
		{"a short answer on that flow", true, false, ip6(addr(me), addr(1), protoTCP, segment(22, 5000, tcpRST)[:19])},
		{"a whole answer", true, true, ip6(addr(me), addr(1), protoTCP, segment(22, 5000, tcpACK))},
		{"UDP with ports alone", false, true, ip6(addr(1), addr(me), protoUDP, ports(5000, 53)[:4])},
	} {
		send := f.Received
		if c.out {
			send = f.Outbound
		}
		if send(c.pkt) != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
	if f.Len() != 2 {
		t.Fatalf("%d flows, want 2", f.Len())
	}
}

func shortConnections(t *testing.T, closed time.Duration, every, run time.Duration) (served, refused int) {
	f, clock := newClosing(t, 1024, 64, closed)
	f.Swap(view(policy{{1, me, protoTCP, 22}: true}))
	in := func(sport uint16, flags uint8) bool {
		return f.Received(ip6(addr(1), addr(me), protoTCP, segment(sport, 22, flags)))
	}
	out := func(sport uint16, flags uint8) bool {
		return f.Outbound(ip6(addr(me), addr(1), protoTCP, segment(22, sport, flags)))
	}
	var swept time.Duration
	for at := time.Duration(0); at < run; at += every {
		*clock = int64(at)
		if at-swept >= 10*time.Second {
			f.Sweep()
			swept = at
		}
		sport := uint16(1024 + int(at/every)%60000)
		if in(sport, tcpSYN) && out(sport, tcpSYN|tcpACK) && in(sport, tcpACK) && in(sport, tcpACK|0x08) && out(sport, tcpACK|0x08) &&
			in(sport, tcpFIN|tcpACK) && out(sport, tcpFIN|tcpACK) && in(sport, tcpACK) {
			served++
		} else {
			refused++
		}
	}
	return served, refused
}

func TestShortConnectionsToOnePeerStayServed(t *testing.T) {
	const every, run = 3 * time.Second, 30 * time.Minute
	if run <= 64*every {
		t.Fatal("the stream is not longer than per_peer connections")
	}
	if served, refused := shortConnections(t, closedIdle, every, run); refused != 0 {
		t.Fatalf("%d of %d short connections refused", refused, served+refused)
	}
	if served, refused := shortConnections(t, time.Hour, every, run); served != 64 || refused == 0 {
		t.Fatalf("without the short idle %d served and %d refused, want 64 served and the rest refused", served, refused)
	}
}

func TestClosingPathDoesNotAllocate(t *testing.T) {
	f, _ := newFilter(t, 1024)
	f.Swap(view(policy{{1, me, protoTCP, 22}: true}))
	fin := ip6(addr(1), addr(me), protoTCP, segment(5000, 22, tcpFIN|tcpACK))
	rst := ip6(addr(me), addr(1), protoTCP, segment(22, 5000, tcpRST))
	syn := ip6(addr(1), addr(me), protoTCP, segment(5000, 22, tcpSYN))
	if !f.Received(syn) {
		t.Fatal("refused")
	}
	if n := testing.AllocsPerRun(1000, func() { f.Received(fin); f.Outbound(rst); f.Received(syn) }); n != 0 {
		t.Fatalf("%v allocations per packet", n)
	}
}

func BenchmarkReceivedClosing(b *testing.B) {
	f, _ := newFilter(b, 1<<16)
	f.Swap(view(policy{{1, me, protoTCP, 22}: true}))
	syn := ip6(addr(1), addr(me), protoTCP, segment(5000, 22, tcpSYN))
	fin := ip6(addr(1), addr(me), protoTCP, segment(5000, 22, tcpFIN|tcpACK))
	f.Received(syn)
	b.ReportAllocs()
	for b.Loop() {
		f.Received(fin)
		f.Received(syn)
	}
}

var closedSeeds = [][]byte{
	{0, 0, 2, 0, 0x02, 1, 8, 0, 0x12, 0, 2, 0, 0x11, 1, 8, 0, 0x11, 2, 2, 0, 0, 3, 0, 0, 0, 1, 8, 0, 0x10, 0, 2, 0, 0x02, 1, 8, 0, 0x12},
	{0, 4, 6, 0, 0x02, 5, 9, 0, 0x12, 4, 6, 0, 0x04, 2, 2, 0, 0, 3, 0, 0, 0, 5, 9, 0, 0x10, 4, 6, 0, 0x02, 5, 9, 0, 0x12},
	{1, 6, 6, 0, 0x02, 6, 9, 1, 0x12, 6, 6, 0, 0x11, 6, 9, 1, 0x11, 2, 2, 0, 0, 3, 0, 0, 0, 6, 9, 1, 0x10, 7, 0, 0, 0, 6, 6, 0, 0x02, 6, 9, 1, 0x12},
	{0, 0, 2, 0, 0x04, 2, 180, 0, 0, 3, 0, 0, 0, 1, 8, 0, 0x10},
}

func TestClosedSeedsDiverge(t *testing.T) {
	for i, seed := range closedSeeds[:3] {
		if n := widens(t, seed); n == 0 {
			t.Errorf("seed %d: the short filter never dropped what the reference passed", i)
		}
	}
}

func FuzzClosedNeverWidens(f *testing.F) {
	for _, seed := range closedSeeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) { widens(t, data) })
}

func widens(t *testing.T, data []byte) int {
	if len(data) < 1 {
		return 0
	}
	diverged := 0
	own := policy{{1, me, protoTCP, 22}: true, {me, 1, protoTCP, 22}: true, {2, me, protoTCP, 5000}: true, {me, 2, protoTCP, 443}: true}
	var v *View
	if data[0]&1 == 0 {
		v = gatewayView(gateway{policy: own, via: lanGrants().via}, "10.0.0.0/8")
	} else {
		v = clientView(client{policy: own, via: clientGrants().via}, clientRoutes()...)
	}
	data = data[1:]
	clock := new(int64)
	short, reference := newClosingAt(t, 4096, 4096, 30*time.Second, clock), newClosingAt(t, 4096, 4096, 30*time.Second, clock)
	short.Swap(v)
	reference.Swap(v)
	portSet := []uint16{22, 443, 5000, 5001}
	lan := ip("10.1.1.1")
	for steps := 0; len(data) >= 4 && steps < 500; steps++ {
		op, a, b, flags := data[0]%8, data[1], data[2], data[3]
		data = data[4:]
		if op == 2 {
			*clock += int64(a) * int64(20*time.Second)
			continue
		}
		if op == 3 {
			short.Sweep()
			reference.Sweep()
			continue
		}
		if op == 7 {
			short.Swap(v)
			reference.Swap(v)
			continue
		}
		p, q := portSet[a%4], portSet[a>>2%4]
		seg := segment(p, q, flags)
		if b&0x80 != 0 {
			seg = seg[:19]
		}
		var pkt []byte
		var in bool
		switch op {
		case 0, 1:
			n := addr(state.FID(1 + b&1))
			if op == 0 {
				pkt, in = ip6(n, addr(me), protoTCP, seg), true
			} else {
				pkt = ip6(addr(me), n, protoTCP, seg)
			}
		case 4:
			pkt, in = ip4(v4(1), lan, protoTCP, seg), true
		case 5:
			pkt = ip4(lan, v4(1), protoTCP, seg)
		case 6:
			if b&1 == 0 {
				pkt = ip4(v4(me), lan, protoTCP, seg)
			} else {
				pkt, in = ip4(lan, v4(me), protoTCP, seg), true
			}
		}
		send, check := short.Outbound, reference.Outbound
		if in {
			send, check = short.Received, reference.Received
		}
		blind := slices.Clone(pkt)
		blind[20+10*(int(pkt[0]>>4)-4)+13] = 0
		got, want := send(pkt), check(blind)
		if got && !want {
			t.Fatalf("step %d: a packet the filter blind to TCP flags drops passed: op %d ports %d→%d flags %#x", steps, op, p, q, flags)
		}
		if want && !got {
			diverged++
		}
		if short.Len() > reference.Len() || reference.Len() > 256 {
			t.Fatalf("step %d: %d flows against %d", steps, short.Len(), reference.Len())
		}
	}
	return diverged
}

func TestClosedIdleAboveTheTCPIdleActsAsIt(t *testing.T) {
	clock := new(int64)
	f, err := New(Config{Capacity: 256, PerPeer: 256, IdleTCP: time.Minute, IdleTCPClosed: 2 * time.Minute, IdleUDP: time.Minute, IdleICMP: time.Second,
		Fragments: 64, FragPeer: 8, FragIdle: 5 * time.Second}, func() int64 { return *clock })
	if err != nil {
		t.Fatal(err)
	}
	if f.Config().IdleTCPClosed != time.Minute {
		t.Fatalf("closed idle %v", f.Config().IdleTCPClosed)
	}
	f.Swap(view(policy{{1, me, protoTCP, 22}: true}))
	if !f.Received(ip6(addr(1), addr(me), protoTCP, segment(5000, 22, tcpRST))) {
		t.Fatal("refused")
	}
	*clock += int64(time.Minute) - 1
	f.Sweep()
	if f.Len() != 1 {
		t.Fatal("a closed flow swept before idle_tcp")
	}
	*clock++
	f.Sweep()
	if f.Len() != 0 {
		t.Fatal("a closed flow kept past idle_tcp")
	}
}

func TestTCPEvents(t *testing.T) {
	for f := range 256 {
		b := uint8(f)
		want := b & (tcpFIN | tcpRST)
		if b&tcpSYN != 0 && b&tcpACK == 0 {
			want |= tcpSYN
		}
		for _, pkt := range [][]byte{
			ip4(v4(1), v4(me), protoTCP, segment(5000, 22, b)),
			ip6(addr(1), addr(me), protoTCP, segment(5000, 22, b)),
		} {
			var p packet
			if !parse(pkt, &p) {
				t.Fatalf("flags %#x refused", b)
			}
			if p.flags != want {
				t.Fatalf("flags %#x: events %#x, want %#x", b, p.flags, want)
			}
		}
	}
}
