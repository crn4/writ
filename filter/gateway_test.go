package filter

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/prefix"
)

func opPrefix(s string) op.Prefix {
	p := netip.MustParsePrefix(s)
	var o op.Prefix
	if p.Addr().Is4() {
		a := p.Addr().As4()
		copy(o.Addr[:], a[:])
		o.Size = 4
	} else {
		o.Addr, o.Size = p.Addr().As16(), 16
	}
	o.Bits = uint8(p.Bits())
	return o
}

func ip(s string) [16]byte { return netip.MustParseAddr(s).As16() }

func trie(prefixes ...string) *prefix.Trie {
	t := prefix.New()
	for _, s := range prefixes {
		p := opPrefix(s)
		t.Insert(p, int32(p.Bits))
	}
	return t
}

func gatewayView(g gateway, routes ...string) *View {
	v := view(g.policy)
	v.Policy = g
	v.Forward = &Forward{
		blocked:   trie("fd00::/8", "100.64.0.0/10", "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32", "192.168.1.1/32", "192.168.1.255/32"),
		connected: trie("192.168.1.0/24"),
		routes:    trie(routes...),
	}
	return v
}

func lanGrants() gateway {
	return gateway{policy: policy{{me, 1, protoTCP, 5001}: true}, via: []viaGrant{
		{1, opPrefix("0.0.0.0/0"), protoTCP, 443},
		{1, opPrefix("0.0.0.0/0"), protoICMP, 0},
		{1, opPrefix("0.0.0.0/0"), protoUDP, 53},
		{1, opPrefix("2001:db8::/32"), protoTCP, 443},
	}}
}

func withOptions(b []byte) []byte {
	out := make([]byte, len(b)+4)
	copy(out, b[:20])
	copy(out[24:], b[20:])
	out[0] = 0x46
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	return out
}

func TestGatewayForwards(t *testing.T) {
	f, _ := newFilter(t, 256)
	f.Swap(gatewayView(lanGrants(), "10.0.0.0/8", "192.168.1.128/25", "2001:db8::/32"))
	lan := ip("10.1.1.1")
	for _, c := range []struct {
		name string
		ok   bool
		do   func() bool
	}{
		{"a permitted flow into the LAN", true, func() bool { return f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443))) }},
		{"its reply from the LAN", true, func() bool { return f.Outbound(ip4(lan, v4(1), protoTCP, ports(443, 5000))) }},
		{"the reply to another client", false, func() bool { return f.Outbound(ip4(lan, v4(2), protoTCP, ports(443, 5000))) }},
		{"the LAN opening a flow", false, func() bool { return f.Outbound(ip4(ip("10.1.1.2"), v4(1), protoTCP, ports(443, 5001))) }},
		{"another port", false, func() bool { return f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 80))) }},
		{"a client without the Allow", false, func() bool { return f.Received(ip4(v4(2), lan, protoTCP, ports(5000, 443))) }},
		{"a source of another peer than the sender", false, func() bool { return f.Inbound(ip4(v4(2), lan, protoTCP, ports(5002, 443)), 1) }},
		{"a source that is no node", false, func() bool { return f.Received(ip4(ip("10.9.9.9"), lan, protoTCP, ports(5000, 443))) }},
		{"IPv6 into a routed prefix", true, func() bool { return f.Received(ip6(addr(1), ip("2001:db8::5"), protoTCP, ports(5000, 443))) }},
		{"IPv6 into the network", false, func() bool { return f.Received(ip6(addr(1), addr(2), protoTCP, ports(5000, 443))) }},
		{"loopback", false, func() bool { return f.Received(ip4(v4(1), ip("127.0.0.2"), protoTCP, ports(5000, 443))) }},
		{"multicast", false, func() bool { return f.Received(ip4(v4(1), ip("224.0.0.251"), protoUDP, ports(5353, 53))) }},
		{"limited broadcast", false, func() bool { return f.Received(ip4(v4(1), ip("255.255.255.255"), protoUDP, ports(68, 53))) }},
		{"the gateway's own LAN address", false, func() bool { return f.Received(ip4(v4(1), ip("192.168.1.1"), protoTCP, ports(5000, 443))) }},
		{"the connected subnet's broadcast", false, func() bool { return f.Received(ip4(v4(1), ip("192.168.1.255"), protoUDP, ports(5000, 53))) }},
		{"a connected host outside the narrower Route", false, func() bool { return f.Received(ip4(v4(1), ip("192.168.1.5"), protoTCP, ports(5000, 443))) }},
		{"a connected host inside the narrower Route", true, func() bool { return f.Received(ip4(v4(1), ip("192.168.1.200"), protoTCP, ports(5000, 443))) }},
		{"IPv4 options", false, func() bool { return f.Received(withOptions(ip4(v4(1), lan, protoTCP, ports(5003, 443)))) }},
		{"a ping into the LAN", true, func() bool { return f.Received(ip4(v4(1), lan, protoICMP, echo(8, 7))) }},
		{"its echo reply", true, func() bool { return f.Outbound(ip4(lan, v4(1), protoICMP, echo(0, 7))) }},
		{"a ping from the LAN on that flow", false, func() bool { return f.Outbound(ip4(lan, v4(1), protoICMP, echo(8, 7))) }},
		{"an echo reply that opens", false, func() bool { return f.Received(ip4(v4(1), lan, protoICMP, echo(0, 8))) }},
	} {
		if c.do() != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
}

func TestGatewayConnectedNeedsANarrowRoute(t *testing.T) {
	f, _ := newFilter(t, 256)
	f.Swap(gatewayView(lanGrants(), "0.0.0.0/0"))
	if f.Received(ip4(v4(1), ip("192.168.1.200"), protoTCP, ports(5000, 443))) {
		t.Fatal("a default Route reached a connected subnet")
	}
	if !f.Received(ip4(v4(1), ip("8.8.8.8"), protoTCP, ports(5000, 443))) {
		t.Fatal("a default Route did not reach outside")
	}
	f.Swap(gatewayView(lanGrants(), "0.0.0.0/0", "192.168.1.0/24"))
	if !f.Received(ip4(v4(1), ip("192.168.1.5"), protoTCP, ports(5000, 443))) {
		t.Fatal("a Route equal to the connected subnet did not open it")
	}
	f.Swap(gatewayView(lanGrants(), "0.0.0.0/0", "192.168.0.0/16"))
	if f.Received(ip4(v4(1), ip("192.168.1.5"), protoTCP, ports(5001, 443))) {
		t.Fatal("a Route wider than the connected subnet opened it")
	}
	if f.Outbound(ip4(ip("192.168.1.5"), v4(1), protoTCP, ports(443, 5000))) {
		t.Fatal("a flow into the connected subnet survived losing its Route")
	}
}

func TestGatewayRechecks(t *testing.T) {
	f, _ := newFilter(t, 256)
	g := lanGrants()
	f.Swap(gatewayView(g, "10.0.0.0/8"))
	lan := ip("10.1.1.1")
	if !f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443))) {
		t.Fatal("refused")
	}
	f.Swap(gatewayView(g, "10.0.0.0/8"))
	if !f.Outbound(ip4(lan, v4(1), protoTCP, ports(443, 5000))) {
		t.Fatal("a still permitted forwarded flow was closed")
	}
	g.via = g.via[1:]
	f.Swap(gatewayView(g, "10.0.0.0/8"))
	if f.Outbound(ip4(lan, v4(1), protoTCP, ports(443, 5000))) || f.Len() != 0 {
		t.Fatal("a forwarded flow outlived its Allow")
	}
	g = lanGrants()
	f.Swap(gatewayView(g, "10.0.0.0/8"))
	f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443)))
	v := gatewayView(g, "10.0.0.0/8")
	v.Forward.blocked.Insert(opPrefix("10.1.1.1/32"), 32)
	f.Swap(v)
	if f.Len() != 0 {
		t.Fatal("a flow to an address that became the gateway's own was kept")
	}
	f.Swap(gatewayView(g, "10.0.0.0/8"))
	f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443)))
	plain := gatewayView(g, "10.0.0.0/8")
	plain.Forward = nil
	f.Swap(plain)
	if f.Len() != 0 || f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443))) {
		t.Fatal("a node that is no gateway forwarded")
	}
}

func icmp6Error(typ uint8, inner []byte) []byte {
	l4 := make([]byte, 8, 8+len(inner))
	l4[0] = typ
	return append(l4, inner...)
}

func icmp4Error(typ uint8, inner []byte) []byte { return icmp6Error(typ, inner) }

func TestICMPErrors(t *testing.T) {
	f, _ := newFilter(t, 256)
	f.Swap(gatewayView(gateway{policy: policy{{me, 2, protoTCP, 443}: true}, via: lanGrants().via}, "10.0.0.0/8"))
	if !f.Outbound(ip6(addr(me), addr(2), protoTCP, ports(7000, 443))) {
		t.Fatal("refused")
	}
	sent := ip6(addr(me), addr(2), protoTCP, ports(7000, 443))
	lan := ip("10.1.1.1")
	if !f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443))) {
		t.Fatal("refused")
	}
	forwarded := ip4(v4(1), lan, protoTCP, ports(5000, 443))
	reply := ip4(lan, v4(1), protoTCP, ports(443, 5000))
	flows := f.Len()
	for _, c := range []struct {
		name string
		ok   bool
		do   func() bool
	}{
		{"an error about our packet from its peer", true, func() bool { return f.Received(ip6(addr(2), addr(me), protoICMPv6, icmp6Error(1, sent[:48]))) }},
		{"a packet too big from a router behind the peer", true, func() bool { return f.Received(ip6(addr(2), addr(me), protoICMPv6, icmp6Error(2, sent))) }},
		{"the same error delivered by another peer", false, func() bool { return f.Received(ip6(addr(3), addr(me), protoICMPv6, icmp6Error(1, sent))) }},
		{"an error addressed to someone else", false, func() bool { return f.Received(ip6(addr(2), addr(1), protoICMPv6, icmp6Error(1, sent))) }},
		{"an error about a flow that is not open", false, func() bool {
			return f.Received(ip6(addr(2), addr(me), protoICMPv6, icmp6Error(1, ip6(addr(me), addr(2), protoTCP, ports(7001, 443)))))
		}},
		{"an error with a cut inner header", false, func() bool { return f.Received(ip6(addr(2), addr(me), protoICMPv6, icmp6Error(1, sent[:44]))) }},
		{"an error about an error", false, func() bool {
			return f.Received(ip6(addr(2), addr(me), protoICMPv6, icmp6Error(1, ip6(addr(me), addr(2), protoICMPv6, icmp6Error(1, sent)))))
		}},
		{"a LAN router's error toward the client", true, func() bool { return f.Outbound(ip4(ip("10.9.9.9"), v4(1), protoICMP, icmp4Error(3, forwarded))) }},
		{"the same error toward another client", false, func() bool { return f.Outbound(ip4(ip("10.9.9.9"), v4(2), protoICMP, icmp4Error(3, forwarded))) }},
		{"the client's error about the LAN's reply", true, func() bool { return f.Received(ip4(v4(1), lan, protoICMP, icmp4Error(3, reply))) }},
		{"another peer forging an error into that flow", false, func() bool { return f.Received(ip4(v4(2), lan, protoICMP, icmp4Error(3, reply))) }},
		{"an IPv4 error type that is not one", false, func() bool { return f.Received(ip4(v4(1), lan, protoICMP, icmp4Error(5, reply))) }},
		{"a v6 error inside IPv4", false, func() bool { return f.Received(ip4(v4(1), lan, protoICMP, icmp4Error(3, sent))) }},
	} {
		if c.do() != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
	if f.Len() != flows {
		t.Fatalf("errors changed the flows: %d, was %d", f.Len(), flows)
	}
}

func fragment4(b []byte, flags uint16, id uint16) []byte {
	b = append([]byte(nil), b...)
	binary.BigEndian.PutUint16(b[4:6], id)
	binary.BigEndian.PutUint16(b[6:8], flags)
	return b
}

func fragment6(b []byte, offset uint16, more bool, id uint32) []byte {
	out := make([]byte, len(b)+8)
	copy(out, b[:40])
	frag := out[40:48]
	frag[0] = b[6]
	off := offset << 3
	if more {
		off |= 1
	}
	binary.BigEndian.PutUint16(frag[2:4], off)
	binary.BigEndian.PutUint32(frag[4:8], id)
	copy(out[48:], b[40:])
	out[6] = protoFragment
	binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-40))
	return out
}

func TestFragments(t *testing.T) {
	f, clock := newFilter(t, 256)
	f.Swap(gatewayView(gateway{policy: policy{{1, me, protoUDP, 53}: true, {2, me, protoUDP, 53}: true}, via: lanGrants().via}, "10.0.0.0/8"))
	udp := ip4(v4(1), v4(me), protoUDP, ports(4001, 53))
	for _, c := range []struct {
		name string
		ok   bool
		pkt  []byte
	}{
		{"a later fragment before its first", false, fragment4(udp, 0x0010, 7)},
		{"a first fragment of a permitted flow", true, fragment4(udp, 0x2000, 7)},
		{"its later fragment", true, fragment4(udp, 0x0010, 7)},
		{"its last fragment", true, fragment4(udp, 0x0020, 7)},
		{"a later fragment of another packet", false, fragment4(udp, 0x0010, 8)},
		{"a later fragment from another peer", false, fragment4(ip4(v4(2), v4(me), protoUDP, ports(4001, 53)), 0x0010, 7)},
		{"a first fragment of a refused flow", false, fragment4(ip4(v4(1), v4(me), protoUDP, ports(4002, 54)), 0x2000, 9)},
		{"a later fragment of that refused packet", false, fragment4(ip4(v4(1), v4(me), protoUDP, ports(4002, 54)), 0x0010, 9)},
		{"a tiny first fragment", false, fragment4(ip4(v4(1), v4(me), protoUDP, ports(4001, 53)[:4]), 0x2000, 10)},
		{"a first TCP fragment without its whole header", false, fragment4(ip4(v4(1), v4(me), protoTCP, ports(4001, 53)[:8]), 0x2000, 11)},
		{"an IPv6 first fragment", true, fragment6(ip6(addr(1), addr(me), protoUDP, ports(4003, 53)), 0, true, 70000)},
		{"its later fragment", true, fragment6(ip6(addr(1), addr(me), protoUDP, ports(4003, 53)), 4, false, 70000)},
		{"an IPv6 later fragment of another packet", false, fragment6(ip6(addr(1), addr(me), protoUDP, ports(4003, 53)), 4, false, 70001)},
		{"an atomic IPv6 fragment", true, fragment6(ip6(addr(1), addr(me), protoUDP, ports(4004, 53)), 0, false, 70002)},
		{"another extension after the fragment header", false, fragment6(ip6(addr(1), addr(me), 60, ports(4005, 53)), 0, true, 70003)},
	} {
		if f.Received(c.pkt) != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
	if f.Inbound(fragment4(udp, 0x0010, 7), 2) || !f.Inbound(fragment4(udp, 0x0010, 7), 1) {
		t.Fatal("a later fragment delivered by another peer's key")
	}
	lan := ip("10.1.1.1")
	query := ip4(v4(1), lan, protoUDP, ports(5000, 53))
	answer := ip4(lan, v4(1), protoUDP, ports(53, 5000))
	if !f.Received(fragment4(query, 0x2000, 20)) || !f.Received(fragment4(query, 0x0010, 20)) {
		t.Fatal("a forwarded fragmented query")
	}
	if !f.Outbound(fragment4(answer, 0x2000, 21)) || !f.Outbound(fragment4(answer, 0x0010, 21)) {
		t.Fatal("a fragmented answer from the LAN")
	}
	if f.Outbound(fragment4(ip4(lan, v4(2), protoUDP, ports(53, 5000)), 0x0010, 21)) {
		t.Fatal("a later fragment toward another client")
	}
	*clock += int64(6 * time.Second)
	if f.Received(fragment4(udp, 0x0010, 7)) {
		t.Fatal("a fragment record outlived its idle time")
	}
	f.Received(fragment4(udp, 0x2000, 30))
	f.Swap(gatewayView(gateway{policy: policy{{1, me, protoUDP, 53}: true}, via: lanGrants().via}, "10.0.0.0/8"))
	if f.Received(fragment4(udp, 0x0010, 30)) {
		t.Fatal("a fragment record survived a new view")
	}
}

func TestFragmentsPerPeer(t *testing.T) {
	f, _ := newFilter(t, 256)
	f.Swap(view(policy{{1, me, protoUDP, 53}: true, {2, me, protoUDP, 53}: true}))
	for i := range 20 {
		f.Received(fragment4(ip4(v4(1), v4(me), protoUDP, ports(uint16(4000+i), 53)), 0x2000, uint16(100+i)))
	}
	recorded := 0
	for i := range 20 {
		if f.Received(fragment4(ip4(v4(1), v4(me), protoUDP, ports(uint16(4000+i), 53)), 0x0010, uint16(100+i))) {
			recorded++
		}
	}
	if recorded != 8 {
		t.Fatalf("peer 1 kept %d fragment records with a limit of 8", recorded)
	}
	b := ip4(v4(2), v4(me), protoUDP, ports(4000, 53))
	if !f.Received(fragment4(b, 0x2000, 1)) || !f.Received(fragment4(b, 0x0010, 1)) {
		t.Fatal("another peer lost its fragments")
	}
}

func TestForwardingDoesNotAllocate(t *testing.T) {
	f, _ := newFilter(t, 1024)
	f.Swap(gatewayView(lanGrants(), "10.0.0.0/8"))
	lan := ip("10.1.1.1")
	in := ip4(v4(1), lan, protoTCP, ports(5000, 443))
	out := ip4(lan, v4(1), protoTCP, ports(443, 5000))
	if !f.Received(in) {
		t.Fatal("refused")
	}
	if n := testing.AllocsPerRun(1000, func() { f.Received(in); f.Outbound(out) }); n != 0 {
		t.Fatalf("%v allocations per packet", n)
	}
}

func BenchmarkForwardFirst(b *testing.B) {
	f, _ := newFilter(b, 1<<16)
	f.Swap(gatewayView(lanGrants(), "10.0.0.0/8", "192.168.1.128/25"))
	pkt := ip4(v4(1), ip("10.1.1.1"), protoTCP, ports(5000, 443))
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		binary.BigEndian.PutUint16(pkt[20:22], uint16(1+i%30000))
		f.Received(pkt)
		if i++; i%30000 == 0 {
			v := f.view.Load()
			f.Swap(nil)
			f.Swap(v)
		}
	}
}

func TestNewForward(t *testing.T) {
	network := params.ULA{0xfd, 1, 2, 3, 4, 5}
	fw, err := NewForward(network, []netip.Addr{netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("::ffff:10.9.9.9")},
		[]op.Prefix{opPrefix("192.168.1.0/24"), opPrefix("10.0.0.0/30"), opPrefix("10.0.0.8/31")},
		[]op.Prefix{opPrefix("0.0.0.0/0"), opPrefix("192.168.1.128/25"), opPrefix("::/0"), opPrefix("10.0.0.0/30")})
	if err != nil {
		t.Fatal(err)
	}
	v := &View{Forward: fw}
	for _, c := range []struct {
		addr string
		ok   bool
	}{
		{"8.8.8.8", true}, {"2001:db9::1", true}, {"192.168.1.200", true},
		{"192.168.1.5", false}, {"192.168.1.1", false}, {"192.168.1.255", false}, {"192.168.1.0", false}, {"2001:db8::1", false}, {"10.9.9.9", false},
		{"10.0.0.1", true}, {"10.0.0.0", false}, {"10.0.0.3", false}, {"10.0.0.9", false}, {"0.1.2.3", false}, {"240.0.0.1", false}, {"255.255.255.255", false},
		{"127.0.0.1", false}, {"224.0.0.1", false}, {"169.254.169.254", false}, {"100.64.0.1", false},
		{"fd01:203:405::9", false}, {"fd01:203:406::9", true}, {"::", false}, {"::1", false}, {"fe80::1", false}, {"ff02::1", false},
	} {
		a := ip(c.addr)
		if got := forwardable(v, &a); got != c.ok {
			t.Errorf("%s: %v", c.addr, got)
		}
	}
}

func TestNewForwardRefuses(t *testing.T) {
	network := params.ULA{0xfd, 1, 2, 3, 4, 5}
	for _, c := range []struct {
		name              string
		locals            []netip.Addr
		connected, routes []op.Prefix
	}{
		{"an invalid local", []netip.Addr{{}}, nil, nil},
		{"a zero connected prefix", nil, []op.Prefix{{}}, nil},
		{"a route longer than its family", nil, nil, []op.Prefix{{Size: 4, Bits: 33}}},
	} {
		if _, err := NewForward(network, c.locals, c.connected, c.routes); err == nil {
			t.Errorf("%s accepted", c.name)
		}
	}
}

func TestViewChangeDuringPacket(t *testing.T) {
	f, _ := newFilter(t, 256)
	old := gatewayView(lanGrants(), "10.0.0.0/8")
	f.Swap(old)
	pkt := ip4(v4(1), ip("10.1.1.1"), protoTCP, ports(5000, 443))
	var p packet
	parse(pkt, &p)
	k := key{local: p.dst, remote: p.src, proto: p.proto, lport: p.dport, rport: p.sport}
	h := hash(f.seed, &k)
	f.Swap(view(policy{}))
	s := f.shard(h)
	s.mu.Lock()
	_, _, _, ok := f.inbound(old, s, &p, &k, h, 0, false)
	s.mu.Unlock()
	if ok || f.Len() != 0 {
		t.Fatal("a packet decided on a replaced view opened a flow")
	}
}

func TestGatewayOpenFlowChecks(t *testing.T) {
	f, clock := newFilter(t, 256)
	f.Swap(gatewayView(lanGrants(), "10.0.0.0/8"))
	lan := ip("10.1.1.1")
	if !f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443))) || !f.Received(ip4(v4(1), lan, protoICMP, echo(8, 7))) {
		t.Fatal("refused")
	}
	for _, c := range []struct {
		name string
		ok   bool
		do   func() bool
	}{
		{"IPv4 options on an open forwarded flow", false, func() bool { return f.Received(withOptions(ip4(v4(1), lan, protoTCP, ports(5000, 443)))) }},
		{"IPv4 options from the LAN", false, func() bool { return f.Outbound(withOptions(ip4(lan, v4(1), protoTCP, ports(443, 5000)))) }},
		{"an open forwarded flow delivered by another peer's key", false, func() bool { return f.Inbound(ip4(v4(1), lan, protoTCP, ports(5000, 443)), 2) }},
		{"an error about an echo flow", true, func() bool {
			return f.Outbound(ip4(ip("10.9.9.9"), v4(1), protoICMP, icmp4Error(11, ip4(v4(1), lan, protoICMP, echo(8, 7)))))
		}},
		{"a later fragment with options", false, func() bool {
			f.Received(fragment4(ip4(v4(1), lan, protoTCP, ports(5000, 443)), 0x2000, 40))
			return f.Received(fragment4(withOptions(ip4(v4(1), lan, protoTCP, ports(5000, 443))), 0x0010, 40))
		}},
	} {
		if c.do() != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
	*clock += int64(59 * time.Second)
	f.Outbound(ip4(ip("10.9.9.9"), v4(1), protoICMP, icmp4Error(11, ip4(v4(1), lan, protoTCP, ports(5000, 443)))))
	*clock += int64(59*time.Minute + 2*time.Second)
	f.Sweep()
	if f.Outbound(ip4(lan, v4(1), protoTCP, ports(443, 5000))) {
		t.Fatal("an error refreshed a flow")
	}
	f.Swap(gatewayView(lanGrants(), "10.0.0.0/8"))
	f.Received(ip4(v4(1), lan, protoUDP, ports(5000, 53)))
	f.Received(fragment4(ip4(v4(1), lan, protoUDP, ports(5000, 53)), 0x2000, 50))
	*clock += int64(4 * time.Second)
	f.Received(fragment4(ip4(v4(1), lan, protoUDP, ports(5000, 53)), 0x0010, 50))
	*clock += int64(2 * time.Second)
	if f.Received(fragment4(ip4(v4(1), lan, protoUDP, ports(5000, 53)), 0x0020, 50)) {
		t.Fatal("later fragments kept their record alive")
	}
	v := gatewayView(lanGrants(), "10.0.0.0/8")
	f.Swap(v)
	f.Received(ip4(v4(1), lan, protoUDP, ports(5001, 53)))
	gone := gatewayView(lanGrants(), "10.0.0.0/8")
	delete(gone.Peers.(peers), v4(1))
	f.Swap(gone)
	if f.Len() != 0 {
		t.Fatal("a forwarded flow outlived its client as a peer")
	}
}

func TestViewChangeEverywhere(t *testing.T) {
	f, _ := newFilter(t, 256)
	g := lanGrants()
	g.policy = policy{{1, me, protoUDP, 53}: true, {me, 1, protoUDP, 53}: true}
	old := gatewayView(g, "10.0.0.0/8")
	f.Swap(old)
	lan := ip("10.1.1.1")
	if !f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443))) || !f.Received(fragment4(ip4(v4(1), v4(me), protoUDP, ports(4000, 53)), 0x2000, 3)) {
		t.Fatal("refused")
	}
	same := gatewayView(g, "10.0.0.0/8")
	f.Swap(same)
	f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443)))
	f.Received(fragment4(ip4(v4(1), v4(me), protoUDP, ports(4000, 53)), 0x2000, 3))
	f.Swap(gatewayView(g, "10.0.0.0/8"))
	var p packet
	if parse(ip4(v4(me), v4(1), protoUDP, ports(4001, 53)), &p); func() bool {
		k := key{local: p.src, remote: p.dst, proto: p.proto, lport: p.sport, rport: p.dport}
		h := hash(f.seed, &k)
		s := f.shard(h)
		s.mu.Lock()
		defer s.mu.Unlock()
		_, _, _, ok := f.outbound(same, s, &p, &k, h)
		return ok
	}() {
		t.Fatal("outbound decided on a replaced view")
	}
	parse(ip4(ip("10.9.9.9"), v4(1), protoICMP, icmp4Error(3, ip4(v4(1), lan, protoTCP, ports(5000, 443)))), &p)
	k := key{local: p.in.dst, remote: p.in.src, proto: p.in.proto, lport: p.in.dport, rport: p.in.sport}
	f.Received(ip4(v4(1), lan, protoTCP, ports(5000, 443)))
	if f.reported(same, &p, &k, &p.dst, 0, false) {
		t.Fatal("an error decided on a replaced view")
	}
	if !f.Received(fragment4(ip4(v4(1), v4(me), protoUDP, ports(4000, 53)), 0x2000, 3)) {
		t.Fatal("refused")
	}
	parse(fragment4(ip4(v4(1), v4(me), protoUDP, ports(4000, 53)), 0x0010, 3), &p)
	if f.later(same, &p, false, 0, false) {
		t.Fatal("a later fragment decided on a replaced view")
	}
	parse(fragment4(ip4(v4(1), v4(me), protoUDP, ports(4002, 53)), 0x2000, 9), &p)
	f.frags.record(f, same, &p, false, 1, 0, false)
	parse(fragment4(ip4(v4(1), v4(me), protoUDP, ports(4002, 53)), 0x0010, 9), &p)
	if f.later(f.view.Load(), &p, false, 0, false) {
		t.Fatal("a fragment recorded on a replaced view")
	}
}
