package filter

import (
	"testing"

	"github.com/crn4/writ/state"
)

const pool state.FID = 20

func memberAddr(n state.FID) [16]byte { return [16]byte{0xfd, 1: 0xaa, 15: byte(n)} }

type memberPeers struct {
	Peers
	ids []state.FID
}

func (m memberPeers) Peer(a *[16]byte) (state.FID, int, bool) {
	for i, n := range m.ids {
		if memberAddr(n) == *a {
			return pool, m.Peers.Nodes() + i, true
		}
	}
	return m.Peers.Peer(a)
}

func (m memberPeers) Count() int { return m.Peers.Nodes() + len(m.ids) }

func (m memberPeers) slot(n state.FID) int {
	for i, id := range m.ids {
		if id == n {
			return m.Peers.Nodes() + i
		}
	}
	return -1
}

func withMembers(v *View, ids ...state.FID) *View {
	v.Peers = memberPeers{v.Peers, ids}
	return v
}

const memberA, memberB state.FID = 5, 6

func TestMembers(t *testing.T) {
	f, _ := newFilter(t, 256)
	pol := policy{{pool, me, protoTCP, 22}: true, {me, 1, protoTCP, 443}: true}
	v := withMembers(view(pol), memberA, memberB)
	f.Swap(v)
	a, b := memberAddr(memberA), memberAddr(memberB)
	ps := v.Peers.(memberPeers)
	if !f.Received(ip6(a, addr(me), protoTCP, ports(5000, 22))) || !f.Received(ip6(b, addr(me), protoTCP, ports(5001, 22))) {
		t.Fatal("members refused on the pool's port")
	}
	sent := ip6(addr(me), a, protoTCP, ports(22, 5000))
	frag := fragment6(ip6(a, addr(me), protoTCP, ports(5000, 22)), 0, true, 77)
	for _, c := range []struct {
		name string
		ok   bool
		do   func() bool
	}{
		{"a reply to member A", true, func() bool { return f.Outbound(sent) }},
		{"member A on a port the pool lacks", false, func() bool { return f.Received(ip6(a, addr(me), protoTCP, ports(5002, 23))) }},
		{"a new flow towards a member", false, func() bool { return f.Outbound(ip6(addr(me), a, protoTCP, ports(6000, 22))) }},
		{"an error about A's flow from A", true, func() bool { return f.Received(ip6(a, addr(me), protoICMPv6, icmp6Error(1, sent))) }},
		{"an error about A's flow from B", false, func() bool { return f.Received(ip6(b, addr(me), protoICMPv6, icmp6Error(1, sent))) }},
		{"an error about A's flow from B, checked", false, func() bool {
			return f.Inbound(ip6(b, addr(me), protoICMPv6, icmp6Error(1, sent)), pool, ps.slot(memberB))
		}},
		{"A's flow delivered as B", false, func() bool {
			return f.Inbound(ip6(a, addr(me), protoTCP, ports(5000, 22)), pool, ps.slot(memberB))
		}},
		{"A's flow delivered as A", true, func() bool {
			return f.Inbound(ip6(a, addr(me), protoTCP, ports(5000, 22)), pool, ps.slot(memberA))
		}},
		{"a new flow from A delivered as B", false, func() bool {
			return f.Inbound(ip6(a, addr(me), protoTCP, ports(5003, 22)), pool, ps.slot(memberB))
		}},
		{"A's first fragment", true, func() bool { return f.Received(frag) }},
		{"A's later fragment delivered as B", false, func() bool {
			return f.Inbound(fragment6(ip6(a, addr(me), protoTCP, ports(5000, 22)), 1, false, 77), pool, ps.slot(memberB))
		}},
		{"A's later fragment delivered as A", true, func() bool {
			return f.Inbound(fragment6(ip6(a, addr(me), protoTCP, ports(5000, 22)), 1, false, 77), pool, ps.slot(memberA))
		}},
	} {
		if c.do() != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
	if f.Len() != 2 {
		t.Fatalf("%d flows", f.Len())
	}
	f.Swap(withMembers(view(pol), memberB))
	if f.Len() != 1 {
		t.Fatalf("%d flows after member A left", f.Len())
	}
	if f.Outbound(sent) || f.Received(ip6(a, addr(me), protoTCP, ports(5000, 22))) {
		t.Fatal("the flow of a member that left is open")
	}
	ps = f.view.Load().Peers.(memberPeers)
	back := ip6(addr(me), b, protoTCP, ports(22, 5001))
	if !f.Inbound(ip6(b, addr(me), protoTCP, ports(5001, 22)), pool, ps.slot(memberB)) || !f.Outbound(back) ||
		!f.Received(ip6(b, addr(me), protoICMPv6, icmp6Error(1, back))) {
		t.Fatal("member B lost its flow when its slot moved")
	}
}

func TestMemberNeverForwarded(t *testing.T) {
	f, _ := newFilter(t, 256)
	g := lanGrants()
	g.via = append(g.via, viaGrant{pool, opPrefix("::/0"), protoTCP, 443})
	f.Swap(withMembers(gatewayView(g, "2001:db8::/32"), memberA))
	if f.Received(ip6(memberAddr(memberA), ip("2001:db8::9"), protoTCP, ports(5000, 443))) {
		t.Fatal("a gateway forwarded a member's flow")
	}
	if !f.Received(ip6(addr(1), ip("2001:db8::9"), protoTCP, ports(5000, 443))) {
		t.Fatal("a node's flow through the gateway was refused")
	}
}
