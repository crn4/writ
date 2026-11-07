package fold

import (
	"errors"
	"strings"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
)

func (n *net) assertGateway(author, era, src, dst string, prefixes ...op.Prefix) error {
	err := n.send(call{author: author, era: era, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow,
			Source: op.Tag{Path: path(src)}, Destination: op.Tag{Path: path(dst)},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 443, High: 443})), Prefixes: must(op.NewPrefixes(prefixes...))}}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.facts["gateway:"+author] = op.FactRef{Author: a, Counter: cnt}
	}
	return err
}

func (n *net) assertRoute(author, era, node string, prefixes ...op.Prefix) error {
	err := n.send(call{author: author, era: era, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: n.facts[node], Prefixes: must(op.NewPrefixes(prefixes...))}}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.facts["route:"+node] = op.FactRef{Author: a, Counter: cnt}
	}
	return err
}

func (n *net) retract(author, era string, facts ...string) error {
	refs := make([]op.FactRef, len(facts))
	for i, f := range facts {
		refs[i] = n.facts[f]
	}
	return n.send(call{author: author, era: era, kind: op.KindRetract, body: func(b *op.Body) {
		b.Retract = op.Retract{Facts: must(op.NewFactRefs(refs...))}
	}})
}

func prefix4(a, b, c, d byte, bits uint8) op.Prefix {
	return op.Prefix{Addr: [16]byte{a, b, c, d}, Size: 4, Bits: bits}
}

func TestGatewayAllowsOnlyRoutedPrefixes(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 10, 30)
	n.okErr(n.enroll("A", "a", "gw", "t1", "t1"))
	n.okErr(n.enroll("A", "a", "client", "t1", "t1"))
	n.okErr(n.assertRoute("A", "a", "gw", prefix4(10, 0, 0, 0, 8)))
	n.okErr(n.assertGateway("A", "a", "t1", "t1", prefix4(10, 1, 2, 0, 24), prefix4(172, 16, 0, 0, 12)))
	b := access.NewBuilder()
	tb := b.Build(n.s, n.now)
	gw, client := n.fid("gw"), n.fid("client")
	inside, outside, unrouted := [16]byte{10, 1, 2, 9}, [16]byte{10, 1, 3, 9}, [16]byte{172, 16, 0, 1}
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"routed and allowed", tb.PermittedVia(client, gw, &inside, 4, op.ProtoTCP, 443)},
		{"routed, not allowed", !tb.PermittedVia(client, gw, &outside, 4, op.ProtoTCP, 443)},
		{"allowed, not routed", !tb.PermittedVia(client, gw, &unrouted, 4, op.ProtoTCP, 443)},
		{"other port", !tb.PermittedVia(client, gw, &inside, 4, op.ProtoTCP, 80)},
		{"not the gateway itself", !tb.Permitted(client, gw, op.ProtoTCP, 443)},
		{"not the reverse", !tb.PermittedVia(gw, client, &inside, 4, op.ProtoTCP, 443)},
	} {
		if !c.ok {
			t.Errorf("%s", c.name)
		}
	}
	if r := tb.Routes(gw); len(r) != 1 || r[0] != prefix4(10, 0, 0, 0, 8) || len(tb.Routes(client)) != 0 {
		t.Fatalf("routes %v, client %v", r, tb.Routes(client))
	}
	n.okErr(n.retract("A", "a", "route:gw"))
	if tb := b.Build(n.s, n.now); tb.PermittedVia(client, gw, &inside, 4, op.ProtoTCP, 443) || len(tb.Rules(gw)) != 0 || len(tb.Routes(gw)) != 0 {
		t.Fatal("an Allow with prefixes outlived the Route on its gateway")
	}
	if !tb.PermittedVia(client, gw, &inside, 4, op.ProtoTCP, 443) {
		t.Fatal("a published table changed after the state did")
	}
}

func TestPersonalDeviceAcceptsOnlyOwnerAllows(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 10, 30)
	n.okErr(n.grant("A", "a", "U", "u", caps("t1", op.ActEnrollOwn), 2, term(10)))
	n.okErr(n.enroll("A", "a", "server", "t1", "t1"))
	n.okErr(n.enroll("U", "u", "laptop", "", "t1"))
	n.okErr(n.assertAllow("A", "a", "t1", "t1"))
	tb := access.NewBuilder().Build(n.s, n.now)
	server, laptop := n.fid("server"), n.fid("laptop")
	if tb.Permitted(server, laptop, op.ProtoTCP, 22) {
		t.Fatal("an admin's Allow reached a personal device")
	}
	if !tb.Permitted(laptop, server, op.ProtoTCP, 22) {
		t.Fatal("a personal device lost its outbound flow")
	}
}

func TestAllowOutOfForceLeavesTable(t *testing.T) {
	for _, c := range []struct {
		name string
		end  func(n *net)
	}{
		{"revoked era", func(n *net) { n.okErr(n.revokeEra("root", "", "b")) }},
		{"expired era", func(n *net) { n.tick(7) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newNet(t)
			n.admin("A", "a", "t1", 4, 30)
			n.admin("B", "b", "t1", 4, 6)
			n.okErr(n.enroll("A", "a", "x", "t1", "t1"))
			n.okErr(n.enroll("A", "a", "y", "t1", "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t1"))
			x, y := n.fid("x"), n.fid("y")
			if !access.NewBuilder().Build(n.s, n.now).Permitted(x, y, op.ProtoTCP, 22) {
				t.Fatal("the Allow is not in the table")
			}
			c.end(n)
			tb := access.NewBuilder().Build(n.s, n.now)
			if !tb.InForce(x) || !tb.InForce(y) {
				t.Fatal("a node left force with the Allow")
			}
			if tb.Permitted(x, y, op.ProtoTCP, 22) || len(tb.Rules(y)) != 0 {
				t.Fatal("an Allow out of force stayed in the table")
			}
		})
	}
}

func TestUserAllowReachesOnlyItsSubject(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 10, 30)
	for _, s := range []string{"U", "V"} {
		n.okErr(n.grant("A", "a", s, s, caps("t1", op.ActEnrollOwn, op.ActRule), 2, term(10)))
		n.okErr(n.enroll(s, s, "laptop-"+strings.ToLower(s), "", "t1"))
	}
	n.okErr(n.enroll("A", "a", "server", "t1", "t1"))
	n.okErr(n.send(call{author: "U", era: "U", kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1")}, Destination: op.Tag{Kind: op.UserTag, Subject: n.id("U")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	}}))
	n.okErr(n.send(call{author: "A", era: "a", kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.UserTag, Subject: n.id("U")}, Destination: op.Tag{Path: path("t1")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 443, High: 443})), Prefixes: must(op.NewPrefixes())}}
	}}))
	tb := access.NewBuilder().Build(n.s, n.now)
	if !tb.Permitted(n.fid("laptop-u"), n.fid("server"), op.ProtoTCP, 443) {
		t.Fatal("an Allow from a user's devices does not reach the server")
	}
	if tb.Permitted(n.fid("laptop-v"), n.fid("server"), op.ProtoTCP, 443) {
		t.Fatal("an Allow from one user's devices let another user's device in")
	}
	if !tb.Permitted(n.fid("server"), n.fid("laptop-u"), op.ProtoTCP, 22) {
		t.Fatal("a user's Allow does not reach the user's device")
	}
	if tb.Permitted(n.fid("server"), n.fid("laptop-v"), op.ProtoTCP, 22) {
		t.Fatal("a user's Allow reached another user's device")
	}
}

func prefix6(bits uint8, addr ...byte) op.Prefix {
	p := op.Prefix{Size: 16, Bits: bits}
	copy(p.Addr[:], addr)
	return p
}

func TestRouteRefusesReservedPrefixes(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 10, 60)
	n.okErr(n.enroll("A", "a", "gw", "t1", "t1"))
	network := n.s.Params().NetworkPrefix
	for _, c := range []struct {
		name     string
		prefix   op.Prefix
		reserved bool
	}{
		{"loopback", prefix4(127, 0, 0, 0, 8), true},
		{"a loopback host", prefix4(127, 0, 0, 1, 32), true},
		{"multicast", prefix4(239, 1, 0, 0, 16), true},
		{"link-local", prefix4(169, 254, 0, 0, 16), true},
		{"cloud metadata", prefix4(169, 254, 169, 254, 32), true},
		{"the network's IPv4", prefix4(100, 64, 0, 0, 10), true},
		{"inside the network's IPv4", prefix4(100, 100, 0, 0, 16), true},
		{"IPv6 loopback", prefix6(128, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1), true},
		{"IPv6 multicast", prefix6(16, 0xff, 0x02), true},
		{"IPv6 link-local", prefix6(64, 0xfe, 0x80), true},
		{"the network's /48", prefix6(48, network[:]...), true},
		{"inside the network's /48", prefix6(64, append(network[:], 0, 1)...), true},
		{"the default route", prefix4(0, 0, 0, 0, 0), false},
		{"the IPv6 default route", prefix6(0), false},
		{"a range holding link-local", prefix4(160, 0, 0, 0, 4), false},
		{"a range starting with multicast", prefix4(224, 0, 0, 0, 3), false},
		{"next to multicast", prefix4(208, 0, 0, 0, 4), false},
		{"next to the network's IPv4", prefix4(100, 128, 0, 0, 10), false},
		{"a private LAN", prefix4(192, 168, 1, 0, 24), false},
		{"another ULA", prefix6(48, 0xfd, 0x99, 1, 2, 3, 4), false},
	} {
		err := n.assertRoute("A", "a", "gw", c.prefix)
		if c.reserved != errors.Is(err, ErrReserved) || !c.reserved && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if err := n.assertRoute("A", "a", "gw", prefix4(10, 0, 0, 0, 8), prefix4(127, 0, 0, 0, 8)); !errors.Is(err, ErrReserved) {
		t.Errorf("a reserved prefix among others: %v", err)
	}
}

func (n *net) assertRouteDNS(author, era, node string, prefixes []op.Prefix, dns ...op.Address) error {
	return n.send(call{author: author, era: era, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: n.facts[node], Prefixes: must(op.NewPrefixes(prefixes...)), DNS: must(op.NewAddresses(dns...))}}
	}})
}

func addr4(a, b, c, d byte) op.Address { return op.Address{Addr: [16]byte{a, b, c, d}, Size: 4} }

func addr6(b [16]byte) op.Address { return op.Address{Addr: b, Size: 16} }

func TestRouteDNSInsideItsPrefixes(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 10, 60)
	n.okErr(n.enroll("A", "a", "gw", "t1", "t1"))
	network := n.s.Params().NetworkPrefix
	corp := []op.Prefix{prefix4(10, 0, 0, 0, 8), prefix4(172, 24, 0, 0, 14)}
	all := []op.Prefix{prefix4(0, 0, 0, 0, 0), prefix6(0)}
	for _, c := range []struct {
		name     string
		prefixes []op.Prefix
		dns      []op.Address
		ok       bool
	}{
		{"inside one prefix", corp, []op.Address{addr4(10, 15, 12, 100)}, true},
		{"one in each prefix", corp, []op.Address{addr4(10, 15, 12, 100), addr4(172, 27, 255, 255)}, true},
		{"four servers", corp, []op.Address{addr4(10, 0, 0, 1), addr4(10, 0, 0, 2), addr4(10, 0, 0, 3), addr4(172, 24, 0, 1)}, true},
		{"the prefix's first address", corp, []op.Address{addr4(172, 24, 0, 0)}, true},
		{"next to the prefix", corp, []op.Address{addr4(172, 28, 0, 1)}, false},
		{"outside every prefix", corp, []op.Address{addr4(1, 1, 1, 1)}, false},
		{"one of two outside", corp, []op.Address{addr4(10, 0, 0, 1), addr4(9, 9, 9, 9)}, false},
		{"IPv6 beside IPv4 prefixes", corp, []op.Address{addr6([16]byte{0xfd, 0x10, 15: 1})}, false},
		{"a public server under the default route", all, []op.Address{addr4(1, 1, 1, 1), addr6([16]byte{0x26, 0x06, 0x47, 0, 0x47, 0, 15: 0x11})}, true},
		{"loopback under the default route", all, []op.Address{addr4(127, 0, 0, 1)}, false},
		{"link-local under the default route", all, []op.Address{addr4(169, 254, 169, 254)}, false},
		{"multicast under the default route", all, []op.Address{addr4(224, 0, 0, 251)}, false},
		{"the network's IPv4 under the default route", all, []op.Address{addr4(100, 64, 0, 1)}, false},
		{"this network 0/8", all, []op.Address{addr4(0, 0, 0, 53)}, false},
		{"broadcast", all, []op.Address{addr4(255, 255, 255, 255)}, false},
		{"class E", all, []op.Address{addr4(240, 0, 0, 1)}, false},
		{"IPv6 loopback", all, []op.Address{addr6([16]byte{15: 1})}, false},
		{"IPv6 unspecified", all, []op.Address{addr6([16]byte{})}, false},
		{"IPv6 link-local", all, []op.Address{addr6([16]byte{0xfe, 0x80, 15: 0x53})}, false},
		{"IPv6 multicast", all, []op.Address{addr6([16]byte{0xff, 0x02, 15: 0xfb})}, false},
		{"the network's IPv6", all, []op.Address{addr6([16]byte{0: network[0], 1: network[1], 2: network[2], 3: network[3], 4: network[4], 5: network[5], 15: 0x53})}, false},
	} {
		err := n.assertRouteDNS("A", "a", "gw", c.prefixes, c.dns...)
		if c.ok && err != nil || !c.ok && !errors.Is(err, ErrDNS) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestRouteDNSAddsNoFlow(t *testing.T) {
	routed := func(dns bool) map[flowKey]bool {
		n := newNet(t)
		n.admin("A", "a", "t1", 10, 60)
		n.okErr(n.enroll("A", "a", "gw", "t1", "t1"))
		n.okErr(n.enroll("A", "a", "c", "t1", "t1"))
		corp := []op.Prefix{prefix4(10, 0, 0, 0, 8)}
		if dns {
			n.okErr(n.assertRouteDNS("A", "a", "gw", corp, addr4(10, 0, 0, 53)))
		} else {
			n.okErr(n.assertRouteDNS("A", "a", "gw", corp))
		}
		n.okErr(n.send(call{author: "A", era: "a", kind: op.KindAssert, body: func(b *op.Body) {
			b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1")}, Destination: op.Tag{Path: path("t1")},
				Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes(prefix4(10, 1, 0, 0, 16)))}}
		}}))
		tb := access.NewBuilder().Build(n.s, n.now)
		if got := tb.Routes(n.fid("gw")); len(got) != 1 || got[0] != corp[0] {
			t.Fatalf("routes %v", got)
		}
		return tableFlows(tb, n.s)
	}
	with, without := routed(true), routed(false)
	if len(with) == 0 {
		t.Fatal("no flows")
	}
	if _, ok := sameFlows(with, without); !ok {
		t.Fatal("DNS servers on a Route changed the flows")
	}
}

func TestTableDeadline(t *testing.T) {
	short := func() op.Caps { return caps("t1", op.ActEnroll, op.ActRule) }
	for _, c := range []struct {
		name string
		run  func(n *net)
	}{
		{"node of a shorter era", func(n *net) { n.okErr(n.enroll("S", "s", "n3", "t1")) }},
		{"tag of a shorter era", func(n *net) { n.okErr(n.assertTag("S", "s", "n1", "t1")) }},
		{"allow of a shorter era", func(n *net) { n.okErr(n.assertAllow("S", "s", "t1", "t1")) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newNet(t)
			n.admin("A", "a", "t1", 4, 6)
			n.okErr(n.enroll("A", "a", "n1", "t1"))
			n.okErr(n.enroll("A", "a", "n2", "t1", "t1"))
			n.okErr(n.grant("A", "a", "S", "s", short(), 1, term(2)))
			b := access.NewBuilder()
			if got := b.Build(n.s, n.now).ValidUntil(); got != n.s.Death(n.eid("a")) {
				t.Fatalf("deadline %d, want the death of the admin's era", got)
			}
			c.run(n)
			if got := b.Build(n.s, n.now).ValidUntil(); got != n.s.Death(n.eid("s")) {
				t.Fatalf("deadline %d, want the death of the shorter era %d", got, n.s.Death(n.eid("s")))
			}
		})
	}
}

func TestOrphanTagGivesNoFlows(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 4, 6)
	n.okErr(n.grant("A", "a", "S", "s", caps("t1", op.ActEnroll), 1, term(5)))
	n.okErr(n.enroll("A", "a", "n1", "t1"))
	n.okErr(n.enroll("A", "a", "n2", "t1", "t1"))
	n.okErr(n.assertTag("S", "s", "n1", "t1"))
	n.okErr(n.assertAllow("A", "a", "t1", "t1"))
	if tb := access.NewBuilder().Build(n.s, n.now); !tb.Linked(n.fid("n1"), n.fid("n2")) {
		t.Fatal("the tag links the nodes")
	}
	n.okErr(n.revokeEra("A", "a", "s"))
	if !n.inForce("n1") {
		t.Fatal("the node outlives the era of its tag")
	}
	if tb := access.NewBuilder().Build(n.s, n.now); tb.Linked(n.fid("n1"), n.fid("n2")) {
		t.Fatal("an orphaned tag still gives a flow")
	}
}
