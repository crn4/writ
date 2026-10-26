package fold

import (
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
	n.okErr(n.retract("A", "a", "route:gw"))
	if tb := b.Build(n.s, n.now); tb.PermittedVia(client, gw, &inside, 4, op.ProtoTCP, 443) || len(tb.Rules(gw)) != 0 {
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
