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
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), self)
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
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), server)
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
	if _, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), server); !errors.Is(err, dataplane.ErrNotInForce) {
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
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), n.fid("server"))
	if err != nil || len(c.Peers) != 1 || !c.Peers[0].HasIPv4 {
		t.Fatalf("peers: %+v %v", c, err)
	}
	v4 := dataplane.Mapped([4]byte{100, 64, 0, 9})
	if f, ok := c.Lookup(&v4); !ok || f != n.fid("legacy") {
		t.Fatal("the IPv4 address does not resolve")
	}
}

func invDataPlane(s *state.State, tb *access.Table, flows map[flowKey]bool) error {
	for i := range s.Facts() {
		self := state.FID(i)
		c, err := dataplane.Build(s, tb, self)
		if !tb.InForce(self) {
			if !errors.Is(err, dataplane.ErrNotInForce) {
				return fmt.Errorf("data plane of node %d not in force: %v", self, err)
			}
			for j := range s.Facts() {
				if tb.Linked(self, state.FID(j)) || tb.Linked(state.FID(j), self) {
					return fmt.Errorf("node %d not in force is linked to %d", self, j)
				}
			}
			continue
		}
		if err != nil {
			return err
		}
		want := map[state.FID]bool{}
		for k := range flows {
			switch {
			case k.dst == self && k.src != self:
				want[k.src] = true
			case k.src == self && k.dst != self:
				want[k.dst] = true
			}
		}
		for j := range s.Facts() {
			if f := state.FID(j); tb.Linked(self, f) != want[f] {
				return fmt.Errorf("node %d: linked to %d is %v, by the flows %v", self, f, tb.Linked(self, f), want[f])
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
		if _, err := dataplane.Build(n.s, tb, self); err != nil {
			b.Fatal(err)
		}
	}
}

func TestLookupDoesNotAllocate(t *testing.T) {
	n, fids := accessNetwork(t, 256)
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), fids[benchGroups*20])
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
	c, err := dataplane.Build(n.s, access.NewBuilder().Build(n.s, n.now), fids[benchGroups*20])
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
