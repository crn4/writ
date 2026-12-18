package fold

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func peersOf(t *testing.T, n *net, self state.FID) []state.FID {
	t.Helper()
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), self, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out []state.FID
	for _, p := range c.Peers {
		out = append(out, p.Node)
	}
	return out
}

func TestDataPlanePeers(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 10, 30)
	n.admin("B", "b", "t2", 10, 30)
	n.okErr(n.enroll("B", "b", "server", "t2", "t2"))
	n.okErr(n.enroll("A", "a", "client", "t1", "t1"))
	n.okErr(n.enroll("A", "a", "other", "t1"))
	server, client, other := n.fid("server"), n.fid("client"), n.fid("other")
	if got := peersOf(t, n, server); len(got) != 0 {
		t.Fatalf("peers without an Allow: %v", got)
	}
	n.okErr(n.assertAllow("B", "b", "t1", "t2"))
	if got := peersOf(t, n, server); !slices.Equal(got, []state.FID{client}) {
		t.Fatalf("server peers: %v", got)
	}
	if got := peersOf(t, n, client); !slices.Equal(got, []state.FID{server}) {
		t.Fatalf("client peers (outbound flow): %v", got)
	}
	if got := peersOf(t, n, other); len(got) != 0 {
		t.Fatalf("a node without a flow has peers: %v", got)
	}
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), server, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr := dataplane.Address(n.s.Params().NetworkPrefix, n.pub("client").Bytes)
	if f, ok := c.Lookup(&addr); !ok || f != client || c.Peers[0].IPv6 != addr || c.Peers[0].WireGuard[0] == 0 {
		t.Fatalf("lookup of the client: %v %v", f, ok)
	}
	stranger := dataplane.Address(n.s.Params().NetworkPrefix, n.pub("other").Bytes)
	near := addr
	near[15] ^= 1
	for _, a := range [][16]byte{stranger, near} {
		if _, ok := c.Lookup(&a); ok {
			t.Fatalf("%x resolved without being a peer's address", a)
		}
	}
	n.okErr(n.retract("B", "b", "allow:B"))
	if got := peersOf(t, n, server); len(got) != 0 {
		t.Fatalf("peers after the Allow was retracted: %v", got)
	}
	n.okErr(n.assertAllow("B", "b", "t1", "t2"))
	n.okErr(n.revokeEra("root", "", "b"))
	if _, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), server, nil); !errors.Is(err, dataplane.ErrNotInForce) {
		t.Fatalf("an orphaned node built a data plane: %v", err)
	}
}

func TestDataPlaneIPv4(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 10, 30)
	n.admin("B", "b", "t2", 10, 30)
	n.okErr(n.enroll("B", "b", "server", "t2", "t2"))
	n.okErr(n.send(call{author: "A", era: "a", kind: op.KindEnroll, sign: []string{"legacy"}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub("legacy"), WireGuard: [32]byte{77}, Owner: op.Owner{Area: path("t1")}, Name: []byte("legacy"),
			HasIPv4: true, IPv4: [4]byte{100, 64, 0, 9}, Tags: must(op.NewPaths(path("t1")))}
	}}))
	a, cnt := n.lastRef("A")
	n.facts["legacy"] = op.FactRef{Author: a, Counter: cnt}
	n.okErr(n.assertAllow("B", "b", "t1", "t2"))
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), n.fid("server"), nil)
	if err != nil || len(c.Peers) != 1 || !c.Peers[0].HasIPv4 {
		t.Fatalf("peers: %+v %v", c, err)
	}
	v4 := dataplane.Mapped([4]byte{100, 64, 0, 9})
	if f, ok := c.Lookup(&v4); !ok || f != n.fid("legacy") {
		t.Fatal("the IPv4 address does not resolve")
	}
}

func invMemberPlane(s *state.State, tb *access.Table, pool state.FID, flows map[flowKey]bool) error {
	c, err := dataplane.BuildMember(s, tb, pool, []byte("member"), [32]byte{1})
	if !s.HolderInForce(pool, tb.Time()) {
		if !errors.Is(err, dataplane.ErrNotInForce) {
			return fmt.Errorf("member plan of pool %d not in force: %v", pool, err)
		}
		return nil
	}
	if err != nil {
		return err
	}
	want := map[state.FID]bool{}
	for k := range flows {
		if k.src == pool {
			want[k.dst] = true
		}
	}
	if len(c.Peers) != len(want) || c.Self != pool || c.Count() != len(want) {
		return fmt.Errorf("pool %d: %d member peers, %d by the flows", pool, len(c.Peers), len(want))
	}
	for _, p := range c.Peers {
		if !want[p.Node] || s.Node(p.Node).Personal {
			return fmt.Errorf("pool %d: member peer %d has no flow or is personal", pool, p.Node)
		}
	}
	return nil
}

func invDataPlane(s *state.State, tb *access.Table, flows map[flowKey]bool) error {
	for i := range s.FactCount() {
		self := state.FID(i)
		if s.Fact(self).Kind == state.FactPool {
			if err := invMemberPlane(s, tb, self, flows); err != nil {
				return err
			}
		}
		c, err := dataplane.Build(s, tb, self, nil)
		if !tb.InForce(self) {
			if !errors.Is(err, dataplane.ErrNotInForce) {
				return fmt.Errorf("data plane of node %d not in force: %v", self, err)
			}
			for j := range s.FactCount() {
				if tb.Linked(self, state.FID(j)) || tb.Linked(state.FID(j), self) || tb.PoolLinked(state.FID(j), self) {
					return fmt.Errorf("node %d not in force is linked to %d", self, j)
				}
			}
			continue
		}
		if err != nil {
			return err
		}
		want, pools := map[state.FID]bool{}, map[state.FID]bool{}
		for k := range flows {
			switch {
			case s.Fact(k.src).Kind == state.FactPool:
				if k.dst == self {
					pools[k.src] = true
				}
			case k.dst == self && k.src != self:
				want[k.src] = true
			case k.src == self && k.dst != self:
				want[k.dst] = true
			}
		}
		for j := range s.FactCount() {
			if f := state.FID(j); tb.Linked(self, f) != want[f] {
				return fmt.Errorf("node %d: linked to %d is %v, by the flows %v", self, f, tb.Linked(self, f), want[f])
			}
			if f := state.FID(j); tb.PoolLinked(f, self) != pools[f] || tb.PoolLinked(self, f) {
				return fmt.Errorf("node %d: pool %d linked is %v, by the flows %v", self, f, tb.PoolLinked(f, self), pools[f])
			}
		}
		if len(c.Peers) != len(want) {
			return fmt.Errorf("node %d: %d peers, %d by the flows", self, len(c.Peers), len(want))
		}
		for _, p := range c.Peers {
			if !want[p.Node] {
				return fmt.Errorf("node %d: peer %d has no flow", self, p.Node)
			}
			key := s.Key(s.Node(p.Node).Key)
			addr := dataplane.Address(s.Params().NetworkPrefix, key.Raw())
			if f, slot, ok := c.Peer(&addr); !ok || f != p.Node || p.IPv6 != addr || c.Peers[slot].Node != p.Node {
				return fmt.Errorf("node %d: peer %d address does not resolve", self, p.Node)
			}
			node := s.Node(p.Node)
			if string(p.WireGuard[:]) != string(s.Key(node.WireGuard).Raw()) || p.HasIPv4 != node.HasIPv4 || p.IPv4 != node.IPv4 {
				return fmt.Errorf("node %d: peer %d keys or IPv4 differ from its record", self, p.Node)
			}
			if p.HasIPv4 {
				v4 := dataplane.Mapped(p.IPv4)
				if f, ok := c.Lookup(&v4); !ok || f != p.Node {
					return fmt.Errorf("node %d: peer %d IPv4 does not resolve to it", self, p.Node)
				}
			}
		}
	}
	return nil
}

func BenchmarkDataPlaneBuild256(b *testing.B) {
	n, fids := accessNetwork(b, 256)
	tb := access.NewBuilder().Build(n.s, n.now)
	self := fids[benchGroups*20]
	b.ReportAllocs()
	for b.Loop() {
		if _, err := dataplane.Build(n.s, tb, self, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func TestLookupDoesNotAllocate(t *testing.T) {
	n, fids := accessNetwork(t, 256)
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), fids[benchGroups*20], nil)
	if err != nil || len(c.Peers) == 0 {
		t.Fatalf("%v", err)
	}
	addr := c.Peers[len(c.Peers)/2].IPv6
	if allocs := testing.AllocsPerRun(100, func() { c.Lookup(&addr) }); allocs != 0 {
		t.Fatalf("Lookup allocates %v times", allocs)
	}
}

func BenchmarkDataPlaneLookup(b *testing.B) {
	n, fids := accessNetwork(b, 256)
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), fids[benchGroups*20], nil)
	if err != nil || len(c.Peers) == 0 {
		b.Fatal(err)
	}
	addr := c.Peers[len(c.Peers)/2].IPv6
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := c.Lookup(&addr); !ok {
			b.Fatal("not found")
		}
	}
}

var _ filter.Peers = (*dataplane.Config)(nil)
var _ filter.Policy = (*access.Table)(nil)

func TestDataPlaneRoutes(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 10, 30)
	for _, name := range []string{"gw", "gw2", "gw3", "client", "far"} {
		n.okErr(n.enroll("A", "a", name, "t1", "t1"))
	}
	n.okErr(n.assertRoute("A", "a", "gw", prefix4(10, 0, 0, 0, 8), prefix4(10, 1, 0, 0, 16), prefix4(192, 168, 0, 0, 16)))
	n.okErr(n.assertRoute("A", "a", "gw2", prefix4(172, 16, 0, 0, 12), prefix4(10, 0, 0, 0, 8)))
	n.okErr(n.assertRoute("A", "a", "gw3", prefix4(0, 0, 0, 0, 0), prefix6(0)))
	n.okErr(n.assertRoute("A", "a", "gw", prefix4(64, 0, 0, 0, 2)))
	n.okErr(n.assertGateway("A", "a", "t1", "t1", prefix4(10, 0, 0, 0, 8)))
	tb := access.NewBuilder().Build(n.s, n.now)
	choice := []dataplane.Choice{
		{Gateway: n.id("gw"), Prefix: prefix4(10, 1, 0, 0, 16)},
		{Gateway: n.id("gw"), Prefix: prefix4(192, 168, 1, 0, 24)},
		{Gateway: n.id("gw2"), Prefix: prefix4(172, 0, 0, 0, 8)},
		{Gateway: n.id("gw2"), Prefix: prefix4(8, 8, 8, 0, 24)},
		{Gateway: n.id("nobody"), Prefix: prefix4(1, 2, 3, 0, 24)},
	}
	c, err := dataplane.Build(n.s, tb, n.fid("client"), choice)
	if err != nil {
		t.Fatal(err)
	}
	routes := map[state.FID][]op.Prefix{}
	for _, p := range c.Peers {
		routes[p.Node] = p.Routes
	}
	if r := routes[n.fid("gw")]; !slices.Equal(r, []op.Prefix{prefix4(10, 1, 0, 0, 16), prefix4(192, 168, 1, 0, 24)}) {
		t.Fatalf("gw routes %v", r)
	}
	if r := routes[n.fid("gw2")]; !slices.Equal(r, []op.Prefix{prefix4(172, 16, 0, 0, 12)}) {
		t.Fatalf("gw2 routes %v", r)
	}
	for _, x := range []struct {
		addr [16]byte
		node state.FID
		ok   bool
	}{
		{dataplane.Mapped([4]byte{10, 1, 2, 3}), n.fid("gw"), true},
		{dataplane.Mapped([4]byte{192, 168, 1, 7}), n.fid("gw"), true},
		{dataplane.Mapped([4]byte{172, 17, 0, 1}), n.fid("gw2"), true},
		{dataplane.Mapped([4]byte{10, 2, 0, 1}), 0, false},
		{dataplane.Mapped([4]byte{8, 8, 8, 8}), 0, false},
		{dataplane.Mapped([4]byte{1, 2, 3, 4}), 0, false},
	} {
		node, slot, ok := c.Via(&x.addr)
		if ok != x.ok || ok && (node != x.node || c.Peers[slot].Node != node) {
			t.Errorf("via %v: %v %v", x.addr[12:], node, ok)
		}
		if _, _, own := c.Peer(&x.addr); own {
			t.Errorf("%v resolved as a peer's own address", x.addr[12:])
		}
	}
	states := c.Explain(n.s, tb, append(choice, dataplane.Choice{Gateway: n.id("client"), Prefix: prefix4(10, 5, 0, 0, 16)}, dataplane.Choice{Gateway: n.id("A"), Prefix: prefix4(10, 6, 0, 0, 16)}))
	want := []dataplane.ChoiceState{dataplane.ChoiceInForce, dataplane.ChoiceNoAllow, dataplane.ChoiceNoAllow, dataplane.ChoiceNoRoute, dataplane.ChoiceNoNode, dataplane.ChoiceSelf, dataplane.ChoiceNoNode}
	if !slices.Equal(states, want) {
		t.Fatalf("explained %v, want %v", states, want)
	}
	n.admin("B", "b", "t2", 10, 30)
	n.okErr(n.enroll("B", "b", "lone", "t2", "t2"))
	n.okErr(n.assertAllow("A", "a", "t2", "t1"))
	tb = access.NewBuilder().Build(n.s, n.now)
	if lone, err := dataplane.Build(n.s, tb, n.fid("lone"), nil); err != nil {
		t.Fatal(err)
	} else if s := lone.Explain(n.s, tb, choice[:1]); s[0] != dataplane.ChoiceNoAllow {
		t.Fatalf("a node outside the gateway Allow: %v", s)
	}
	unchecked := []dataplane.Choice{{Gateway: n.id("gw3"), Prefix: prefix4(100, 64, 1, 0, 24)}, {Gateway: n.id("gw3"), Prefix: prefix4(127, 0, 0, 0, 8)}}
	if c, err := dataplane.Build(n.s, tb, n.fid("client"), unchecked); err != nil || slices.ContainsFunc(c.Peers, func(p dataplane.Peer) bool { return len(p.Routes) != 0 }) {
		t.Fatalf("a reserved prefix through a default Route: %v", err)
	}
	exit := []dataplane.Choice{{Gateway: n.id("gw3"), Prefix: prefix4(0, 0, 0, 0, 0)}, {Gateway: n.id("gw3"), Prefix: prefix6(0)}}
	if err := dataplane.CheckChoice(n.s.Params().NetworkPrefix, exit, 8); err != nil {
		t.Fatal(err)
	}
	ula := n.s.Params().NetworkPrefix
	ex, err := dataplane.Build(n.s, tb, n.fid("client"), exit)
	if err != nil {
		t.Fatal(err)
	}
	gw3 := n.fid("gw3")
	for _, p := range ex.Peers {
		if p.Node == gw3 && !slices.Equal(p.Routes, slices.Concat(dataplane.Routable(ula, prefix4(0, 0, 0, 0, 0)), dataplane.Routable(ula, prefix6(0)))) || p.Node != gw3 && len(p.Routes) != 0 {
			t.Fatalf("exit routes of %d: %v", p.Node, p.Routes)
		}
	}
	own := []op.Prefix{prefix4(100, 64, 0, 0, 10), prefix4(127, 0, 0, 0, 8), prefix6(48, ula[:]...), prefix6(10, 0xfe, 0x80)}
	for _, p := range ex.Peers {
		for _, r := range p.Routes {
			if slices.ContainsFunc(own, func(x op.Prefix) bool { _, ok := access.Overlap(&r, &x); return ok }) {
				t.Fatalf("exit route %v of %d overlaps an excluded range", r, p.Node)
			}
		}
	}
	again, err := dataplane.Build(n.s, tb, n.fid("client"), exit)
	if err != nil || !slices.EqualFunc(again.Peers, ex.Peers, func(a, b dataplane.Peer) bool { return slices.Equal(a.Routes, b.Routes) }) {
		t.Fatalf("a second build gives other exit routes: %v", err)
	}
	narrow := []dataplane.Choice{{Gateway: n.id("gw"), Prefix: prefix4(0, 0, 0, 0, 0)}, {Gateway: n.id("gw"), Prefix: prefix6(0)}}
	nx, err := dataplane.Build(n.s, tb, n.fid("client"), narrow)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range nx.Peers {
		if p.Node == n.fid("gw") && !slices.Equal(p.Routes, slices.Concat([]op.Prefix{prefix4(10, 0, 0, 0, 8)}, dataplane.Routable(ula, prefix4(64, 0, 0, 0, 2)), []op.Prefix{prefix4(192, 168, 0, 0, 16)})) || p.Node != n.fid("gw") && len(p.Routes) != 0 {
			t.Fatalf("exit through a narrower Route, routes of %d: %v", p.Node, p.Routes)
		}
	}
	for _, x := range []struct {
		addr [16]byte
		ok   bool
	}{
		{dataplane.Mapped([4]byte{64, 0, 0, 1}), true},
		{dataplane.Mapped([4]byte{10, 2, 0, 1}), true},
		{dataplane.Mapped([4]byte{126, 255, 255, 255}), true},
		{dataplane.Mapped([4]byte{100, 64, 0, 9}), false},
		{dataplane.Mapped([4]byte{127, 0, 0, 1}), false},
		{dataplane.Mapped([4]byte{8, 8, 8, 8}), false},
	} {
		if _, _, ok := nx.Via(&x.addr); ok != x.ok {
			t.Errorf("exit through a narrower Route, via %x: %v", x.addr, ok)
		}
	}
	netAddr := dataplane.Address(n.s.Params().NetworkPrefix, n.pub("nobody").Bytes)
	for _, x := range []struct {
		addr [16]byte
		ok   bool
	}{
		{dataplane.Mapped([4]byte{8, 8, 8, 8}), true},
		{[16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}, true},
		{dataplane.Mapped([4]byte{100, 64, 0, 9}), false},
		{netAddr, false},
		{dataplane.Mapped([4]byte{169, 254, 1, 1}), false},
		{dataplane.Mapped([4]byte{224, 0, 0, 251}), false},
		{dataplane.Mapped([4]byte{127, 0, 0, 1}), false},
		{dataplane.Mapped([4]byte{255, 255, 255, 255}), false},
		{[16]byte{0xfe, 0x80, 15: 1}, false},
		{[16]byte{0xff, 0x02, 15: 1}, false},
		{[16]byte{15: 1}, false},
	} {
		node, _, ok := ex.Via(&x.addr)
		if ok != x.ok || ok && node != gw3 {
			t.Errorf("exit via %x: %v %v", x.addr, node, ok)
		}
	}
	if far, err := dataplane.Build(n.s, tb, n.fid("far"), nil); err != nil || far.Explain(n.s, tb, choice[:1])[0] != dataplane.ChoiceInForce {
		t.Fatalf("far: %v", err)
	}
	if _, err := dataplane.Build(n.s, tb, n.fid("client"), nil); err != nil {
		t.Fatal(err)
	}
	clash := []dataplane.Choice{{Gateway: n.id("gw"), Prefix: prefix4(10, 1, 0, 0, 16)}, {Gateway: n.id("gw2"), Prefix: prefix4(10, 1, 2, 0, 24)}}
	if _, err := dataplane.Build(n.s, tb, n.fid("client"), clash); !errors.Is(err, dataplane.ErrChoice) {
		t.Fatalf("overlapping routes through two gateways: %v", err)
	}
	for k := range n.s.KeyCount() {
		key := n.s.Key(state.KID(k))
		if key.Role == state.RoleNode {
			continue
		}
		c, err := dataplane.Build(n.s, tb, n.fid("client"), []dataplane.Choice{{Gateway: key.ID, Prefix: prefix4(10, 0, 0, 0, 8)}})
		if err != nil || slices.ContainsFunc(c.Peers, func(p dataplane.Peer) bool { return len(p.Routes) != 0 }) {
			t.Fatalf("a key that is no node's chose a gateway: %v", err)
		}
	}
	if c, err := dataplane.Build(n.s, tb, n.fid("far"), []dataplane.Choice{{Gateway: n.id("client"), Prefix: prefix4(10, 0, 0, 0, 8)}}); err != nil || slices.ContainsFunc(c.Peers, func(p dataplane.Peer) bool { return len(p.Routes) != 0 }) {
		t.Fatalf("a node without Routes got routed prefixes: %v", err)
	}
}
