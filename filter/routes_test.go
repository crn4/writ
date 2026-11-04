package filter

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/prefix"
	"github.com/crn4/writ/state"
)

type routeTo struct {
	prefix op.Prefix
	node   state.FID
}

type routedPeers struct {
	peers
	trie *prefix.Trie
}

func routed(p peers, routes ...routeTo) routedPeers {
	t := prefix.New()
	for _, rt := range routes {
		t.Insert(rt.prefix, int32(rt.node))
	}
	return routedPeers{p, t}
}

func (r routedPeers) Via(a *[16]byte) (state.FID, int, bool) {
	n, ok := r.trie.Lookup(a)
	if !ok {
		return 0, 0, false
	}
	return state.FID(n), int(n) - 1, true
}

type clientGrant struct {
	gw     state.FID
	prefix op.Prefix
	proto  uint8
	port   uint16
}

type client struct {
	policy
	via []clientGrant
}

func (c client) PermittedVia(src, gw state.FID, a *[16]byte, size uint8, proto uint8, port uint16) bool {
	for _, g := range c.via {
		p := g.prefix
		if src == me && g.gw == gw && p.Size == size && g.proto == proto && (g.port == 0 || g.port == port) && within(&p, a) {
			return true
		}
	}
	return false
}

func clientView(c client, routes ...routeTo) *View {
	v := view(c.policy)
	v.Policy = c
	v.Peers = routed(v.Peers.(peers), routes...)
	return v
}

func clientGrants() client {
	return client{policy: policy{{1, me, protoTCP, 22}: true, {me, 1, protoTCP, 22}: true}, via: []clientGrant{
		{1, opPrefix("10.1.0.0/16"), protoTCP, 443},
		{1, opPrefix("10.1.0.0/16"), protoICMP, 0},
		{2, opPrefix("10.2.0.0/16"), protoUDP, 53},
		{1, opPrefix("2001:db8::/32"), protoTCP, 443},
	}}
}

func clientRoutes() []routeTo {
	return []routeTo{{opPrefix("10.1.0.0/16"), 1}, {opPrefix("10.2.0.0/16"), 2}, {opPrefix("2001:db8::/32"), 1}}
}

func TestClientRoutes(t *testing.T) {
	f, _ := newFilter(t, 256)
	f.Swap(clientView(clientGrants(), clientRoutes()...))
	target, dns, v6 := ip("10.1.1.1"), ip("10.2.0.1"), ip("2001:db8::5")
	for _, c := range []struct {
		name string
		ok   bool
		do   func() bool
	}{
		{"a flow into a routed prefix", true, func() bool { return f.Outbound(ip4(v4(me), target, protoTCP, ports(5000, 443))) }},
		{"its reply through the gateway", true, func() bool { return f.from(ip4(target, v4(me), protoTCP, ports(443, 5000)), 1) }},
		{"its reply through another gateway", false, func() bool { return f.from(ip4(target, v4(me), protoTCP, ports(443, 5000)), 2) }},
		{"the LAN opening a flow", false, func() bool { return f.Received(ip4(target, v4(me), protoTCP, ports(443, 5001))) }},
		{"a LAN host opening toward a listening port", false, func() bool { return f.Received(ip4(target, v4(me), protoTCP, ports(6000, 22))) }},
		{"a port the Allow does not name", false, func() bool { return f.Outbound(ip4(v4(me), target, protoTCP, ports(5000, 80))) }},
		{"an unrouted target", false, func() bool { return f.Outbound(ip4(v4(me), ip("10.3.0.1"), protoTCP, ports(5000, 443))) }},
		{"a target routed through the other gateway on its port", true, func() bool { return f.Outbound(ip4(v4(me), dns, protoUDP, ports(5300, 53))) }},
		{"that answer through its gateway", true, func() bool { return f.from(ip4(dns, v4(me), protoUDP, ports(53, 5300)), 2) }},
		{"that answer through the first gateway", false, func() bool { return f.from(ip4(dns, v4(me), protoUDP, ports(53, 5300)), 1) }},
		{"the other gateway's target on the first one's port", false, func() bool { return f.Outbound(ip4(v4(me), dns, protoTCP, ports(5000, 443))) }},
		{"a source that is not ours", false, func() bool { return f.Outbound(ip4(ip("192.168.0.2"), target, protoTCP, ports(5002, 443))) }},
		{"IPv6 into a routed prefix", true, func() bool { return f.Outbound(ip6(addr(me), v6, protoTCP, ports(5000, 443))) }},
		{"its IPv6 reply", true, func() bool { return f.Received(ip6(v6, addr(me), protoTCP, ports(443, 5000))) }},
		{"a ping into the LAN", true, func() bool { return f.Outbound(ip4(v4(me), target, protoICMP, echo(8, 7))) }},
		{"its echo reply", true, func() bool { return f.from(ip4(target, v4(me), protoICMP, echo(0, 7)), 1) }},
		{"a ping from the LAN on that flow", false, func() bool { return f.from(ip4(target, v4(me), protoICMP, echo(8, 7)), 1) }},
		{"an echo reply that opens", false, func() bool { return f.Outbound(ip4(v4(me), target, protoICMP, echo(0, 8))) }},
		{"our echo reply on our own ping", false, func() bool { return f.Outbound(ip4(v4(me), target, protoICMP, echo(0, 7))) }},
		{"a LAN host on a port its gateway may open", false, func() bool { return f.from(ip4(target, v4(me), protoTCP, ports(6001, 22)), 1) }},
		{"the gateway itself on that port", true, func() bool { return f.from(ip4(v4(1), v4(me), protoTCP, ports(6001, 22)), 1) }},
		{"a gateway's own address is not routed", false, func() bool { return f.Received(ip4(v4(1), v4(me), protoTCP, ports(443, 5000))) }},
	} {
		if c.do() != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
}

func TestClientRouteErrors(t *testing.T) {
	f, _ := newFilter(t, 256)
	f.Swap(clientView(clientGrants(), clientRoutes()...))
	target := ip("10.1.1.1")
	sent := ip4(v4(me), target, protoTCP, ports(5000, 443))
	if !f.Outbound(sent) {
		t.Fatal("refused")
	}
	reply := ip4(target, v4(me), protoTCP, ports(443, 5000))
	own := ip4(v4(me), v4(1), protoTCP, ports(5100, 22))
	if !f.Outbound(own) {
		t.Fatal("refused")
	}
	flows := f.Len()
	for _, c := range []struct {
		name string
		ok   bool
		do   func() bool
	}{
		{"the gateway's own error", true, func() bool { return f.from(ip4(v4(1), v4(me), protoICMP, icmp4Error(3, sent)), 1) }},
		{"a router inside the routed prefix", true, func() bool { return f.from(ip4(ip("10.1.9.9"), v4(me), protoICMP, icmp4Error(11, sent)), 1) }},
		{"a router outside every routed prefix", false, func() bool { return f.Received(ip4(ip("8.8.8.8"), v4(me), protoICMP, icmp4Error(3, sent))) }},
		{"a router routed through the other gateway", false, func() bool { return f.Received(ip4(ip("10.2.9.9"), v4(me), protoICMP, icmp4Error(3, sent))) }},
		{"the other gateway's own error", false, func() bool { return f.Received(ip4(v4(2), v4(me), protoICMP, icmp4Error(3, sent))) }},
		{"the error delivered by the other gateway", false, func() bool { return f.from(ip4(v4(1), v4(me), protoICMP, icmp4Error(3, sent)), 2) }},
		{"a routed router's error about a flow to the gateway itself", false, func() bool { return f.Received(ip4(ip("10.1.9.9"), v4(me), protoICMP, icmp4Error(3, own))) }},
		{"the gateway's error about a flow to itself", true, func() bool { return f.Received(ip4(v4(1), v4(me), protoICMP, icmp4Error(3, own))) }},
		{"our error about the LAN's reply", true, func() bool { return f.Outbound(ip4(v4(me), target, protoICMP, icmp4Error(3, reply))) }},
		{"our error about a reply on no flow", false, func() bool {
			return f.Outbound(ip4(v4(me), target, protoICMP, icmp4Error(3, ip4(target, v4(me), protoTCP, ports(443, 5009)))))
		}},
	} {
		if c.do() != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
	if f.Len() != flows {
		t.Fatalf("errors changed the flows: %d, was %d", f.Len(), flows)
	}
}

func TestClientRouteFragments(t *testing.T) {
	f, _ := newFilter(t, 256)
	f.Swap(clientView(clientGrants(), clientRoutes()...))
	dns := ip("10.2.0.1")
	query := ip4(v4(me), dns, protoUDP, ports(5300, 53))
	answer := ip4(dns, v4(me), protoUDP, ports(53, 5300))
	if !f.Outbound(fragment4(query, 0x2000, 40)) || !f.Outbound(fragment4(query, 0x0010, 40)) {
		t.Fatal("a fragmented query into a routed prefix")
	}
	if !f.from(fragment4(answer, 0x2000, 41), 2) {
		t.Fatal("the first fragment of the answer")
	}
	if f.from(fragment4(answer, 0x0010, 41), 1) {
		t.Fatal("a later fragment through another gateway")
	}
	if !f.from(fragment4(answer, 0x0010, 41), 2) || !f.Received(fragment4(answer, 0x0020, 41)) {
		t.Fatal("later fragments of the answer")
	}
}

func TestClientRouteRecheck(t *testing.T) {
	f, _ := newFilter(t, 256)
	g := clientGrants()
	f.Swap(clientView(g, clientRoutes()...))
	target := ip("10.1.1.1")
	open := func(port uint16) bool { return f.Outbound(ip4(v4(me), target, protoTCP, ports(port, 443))) }
	reply := func(port uint16, gw state.FID) bool {
		return f.from(ip4(target, v4(me), protoTCP, ports(443, port)), gw)
	}
	if !open(5000) {
		t.Fatal("refused")
	}
	f.Swap(clientView(g, clientRoutes()...))
	if !reply(5000, 1) {
		t.Fatal("an unchanged choice closed the flow")
	}
	moved := g
	moved.via = append([]clientGrant{{2, opPrefix("10.1.0.0/16"), protoTCP, 443}}, g.via...)
	f.Swap(clientView(moved, routeTo{opPrefix("10.1.0.0/16"), 2}, routeTo{opPrefix("10.2.0.0/16"), 2}))
	if reply(5000, 1) || reply(5000, 2) || f.Received(ip4(target, v4(me), protoTCP, ports(443, 5000))) {
		t.Fatal("a flow survived its prefix moving to another gateway")
	}
	if !open(5001) || !reply(5001, 2) {
		t.Fatal("the new gateway does not carry the prefix")
	}
	f.Swap(clientView(client{via: g.via[1:]}, routeTo{opPrefix("10.1.0.0/16"), 2}))
	if reply(5001, 2) {
		t.Fatal("a flow survived losing its Allow")
	}
	f.Swap(clientView(g, clientRoutes()...))
	if !open(5003) {
		t.Fatal("refused")
	}
	f.Swap(clientView(g))
	if reply(5003, 1) || open(5004) {
		t.Fatal("a flow survived the choice being dropped")
	}
}

func TestGatewayIgnoresRoutedSources(t *testing.T) {
	f, _ := newFilter(t, 256)
	v := gatewayView(lanGrants(), "10.0.0.0/8")
	v.Peers = routed(v.Peers.(peers), routeTo{opPrefix("172.16.0.0/12"), 1})
	f.Swap(v)
	lan := ip("10.1.1.1")
	if f.from(ip4(ip("172.16.0.9"), lan, protoTCP, ports(5000, 443)), 1) {
		t.Fatal("a gateway forwarded a source taken from a routed prefix")
	}
	if !f.from(ip4(v4(1), lan, protoTCP, ports(5000, 443)), 1) {
		t.Fatal("refused")
	}
	if f.Outbound(ip4(lan, ip("172.16.0.9"), protoTCP, ports(443, 5000))) {
		t.Fatal("a LAN reply toward a routed address")
	}
}

func TestRoutedPathDoesNotAllocate(t *testing.T) {
	f, _ := newFilter(t, 1024)
	f.Swap(clientView(clientGrants(), clientRoutes()...))
	target := ip("10.1.1.1")
	out := ip4(v4(me), target, protoTCP, ports(5000, 443))
	if !f.Outbound(out) {
		t.Fatal("refused")
	}
	in := ip4(target, v4(me), protoTCP, ports(443, 5000))
	if n := testing.AllocsPerRun(1000, func() { f.Outbound(out); f.from(in, 1) }); n != 0 {
		t.Fatalf("%v allocations per packet", n)
	}
}

func routedBench(b *testing.B) (*Filter, []byte, []byte) {
	f, _ := newFilter(b, 1<<16)
	routes := clientRoutes()
	for i := range 200 {
		routes = append(routes, routeTo{opPrefix(netip.PrefixFrom(netip.AddrFrom4([4]byte{172, byte(16 + i/64), byte(i % 64 * 4), 0}), 22).String()), 3})
	}
	f.Swap(clientView(clientGrants(), routes...))
	target := ip("10.1.1.1")
	return f, ip4(v4(me), target, protoTCP, ports(5000, 443)), ip4(target, v4(me), protoTCP, ports(443, 5000))
}

func BenchmarkRoutedEstablished(b *testing.B) {
	f, out, in := routedBench(b)
	if !f.Outbound(out) {
		b.Fatal("refused")
	}
	b.ReportAllocs()
	for b.Loop() {
		f.from(in, 1)
	}
}

func BenchmarkRoutedFirst(b *testing.B) {
	f, out, _ := routedBench(b)
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		binary.BigEndian.PutUint16(out[20:22], uint16(1+i%30000))
		f.Outbound(out)
		if i++; i%30000 == 0 {
			v := f.view.Load()
			f.Swap(nil)
			f.Swap(v)
		}
	}
}
