package fold

import (
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func ownCaps(area string, routeOwn bool) op.Caps {
	cs := []op.Cap{{Action: op.ActEnrollOwn, Area: must(op.NewArea(op.AreaItem{Path: path(area), Subtree: true}))}}
	if routeOwn {
		cs = append(cs, op.Cap{Action: op.ActRouteOwn})
	}
	return must(op.NewCaps(cs...))
}

func (n *net) enrollDevice(author, era, name string, v4 byte, tags ...string) {
	n.t.Helper()
	ps := make([]op.Path, len(tags))
	for i, t := range tags {
		ps[i] = path(strings.Split(t, "/")...)
	}
	n.wg++
	n.okErr(n.send(call{author: author, era: era, kind: op.KindEnroll, sign: []string{name}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub(name), WireGuard: [32]byte{n.wg}, Owner: op.Owner{Personal: true, Subject: n.id(author)},
			Name: []byte(name), HasIPv4: true, IPv4: [4]byte{100, 64, 0, v4}, Tags: must(op.NewPaths(ps...))}
	}}))
	a, cnt := n.lastRef(author)
	n.facts[name] = op.FactRef{Author: a, Counter: cnt}
}

func user(n *net, s string) op.Tag { return op.Tag{Kind: op.UserTag, Subject: n.id(s)} }

func tagOf(p string) op.Tag { return op.Tag{Path: path(strings.Split(p, "/")...)} }

func (n *net) allowVia(author, era string, src, dst op.Tag, prefixes ...op.Prefix) error {
	return n.send(call{author: author, era: era, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: src, Destination: dst,
			Ports:    must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22}, op.PortRange{Proto: op.ProtoTCP, Low: 443, High: 443})),
			Prefixes: must(op.NewPrefixes(prefixes...))}}
	}})
}

var (
	work     = prefix4(10, 0, 0, 0, 8)
	workVPN  = prefix4(172, 24, 0, 0, 14)
	homeLAN  = prefix4(192, 168, 0, 0, 16)
	behindGW = []op.Prefix{work, workVPN}
)

func macGatewayNet(t *testing.T) *net {
	n := newNet(t)
	n.okErr(n.grant("root", "", "me", "me-old", ownCaps("me", false), 4, term(30)))
	n.okErr(n.grant("root", "", "me", "me", ownCaps("me", true), 4, term(30)))
	corp := must(op.NewArea(op.AreaItem{Path: path("corp"), Subtree: true}))
	admin := []op.Cap{{Action: op.ActRouteOwn}}
	for _, a := range adminActs {
		admin = append(admin, op.Cap{Action: a, Area: corp})
	}
	n.okErr(n.grant("root", "", "A", "a", must(op.NewCaps(admin...)), 10, term(30)))
	n.okErr(n.grant("A", "a", "W", "w", ownCaps("corp", true), 2, term(20)))
	n.okErr(n.enroll("A", "a", "srv", "corp", "corp"))
	n.enrollDevice("me", "me", "mac", 2)
	n.enrollDevice("me", "me", "phone", 3)
	n.enrollDevice("W", "w", "w-laptop", 4)
	return n
}

func TestOwnerPhoneThroughOwnMac(t *testing.T) {
	n := macGatewayNet(t)
	for _, c := range []struct {
		name string
		send func() error
	}{
		{"Route without route-own", func() error { return n.assertRoute("me", "me-old", "mac", behindGW...) }},
		{"Route by another member", func() error { return n.assertRoute("W", "w", "mac", behindGW...) }},
		{"Route by an admin", func() error { return n.assertRoute("A", "a", "mac", behindGW...) }},
		{"Allow without route-own", func() error { return n.allowVia("me", "me-old", user(n, "me"), user(n, "me"), behindGW...) }},
		{"Allow by another member", func() error { return n.allowVia("W", "w", user(n, "W"), user(n, "me"), behindGW...) }},
		{"Allow by an admin", func() error { return n.allowVia("A", "a", tagOf("corp"), user(n, "me"), behindGW...) }},
	} {
		if err := c.send(); err != ErrRight {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	n.okErr(n.assertRoute("me", "me", "mac", behindGW...))
	n.okErr(n.allowVia("me", "me", user(n, "me"), user(n, "me"), behindGW...))
	tb := access.NewBuilder().Build(n.s, n.now)
	mac, phone, laptop, srv := n.fid("mac"), n.fid("phone"), n.fid("w-laptop"), n.fid("srv")
	for _, c := range []struct {
		src, via state.FID
		addr     [4]byte
		port     uint16
		want     bool
	}{
		{phone, mac, [4]byte{10, 1, 2, 3}, 443, true},
		{phone, mac, [4]byte{172, 27, 255, 1}, 22, true},
		{phone, mac, [4]byte{172, 28, 0, 1}, 22, false},
		{phone, mac, [4]byte{192, 168, 1, 1}, 443, false},
		{phone, mac, [4]byte{10, 1, 2, 3}, 80, false},
		{laptop, mac, [4]byte{10, 1, 2, 3}, 443, false},
		{srv, mac, [4]byte{10, 1, 2, 3}, 443, false},
		{mac, phone, [4]byte{10, 1, 2, 3}, 443, false},
	} {
		addr := [16]byte{c.addr[0], c.addr[1], c.addr[2], c.addr[3]}
		if got := tb.PermittedVia(c.src, c.via, &addr, 4, op.ProtoTCP, c.port); got != c.want {
			t.Errorf("%d via %d to %v:%d: %v", c.src, c.via, c.addr, c.port, got)
		}
	}
	if tb.Permitted(phone, mac, op.ProtoTCP, 443) || !tb.Linked(phone, mac) || tb.Linked(laptop, mac) || tb.Linked(srv, mac) {
		t.Fatal("the Allow to prefixes behind the Mac reaches the Mac itself or links another node")
	}
	choice := []dataplane.Choice{{Gateway: n.id("mac"), Prefix: work}, {Gateway: n.id("mac"), Prefix: workVPN}, {Gateway: n.id("mac"), Prefix: homeLAN}}
	c, err := dataplane.Build(n.s, tb, phone, choice)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Peers) != 1 || c.Peers[0].Node != mac || !slices.Equal(c.Peers[0].Routes, behindGW) {
		t.Fatalf("phone peers %+v", c.Peers)
	}
	for _, x := range []struct {
		addr [4]byte
		ok   bool
	}{{[4]byte{10, 9, 9, 9}, true}, {[4]byte{172, 25, 0, 1}, true}, {[4]byte{192, 168, 1, 1}, false}} {
		addr := dataplane.Mapped(x.addr)
		if node, _, ok := c.Via(&addr); ok != x.ok || ok && node != mac {
			t.Errorf("phone via %v: %d %v", x.addr, node, ok)
		}
	}
	w, err := dataplane.Build(n.s, tb, laptop, choice[:1])
	if err != nil {
		t.Fatal(err)
	}
	if s := w.Explain(n.s, tb, choice[:1]); len(w.Peers) != 0 || s[0] == dataplane.ChoiceInForce {
		t.Fatalf("another member's device through the Mac: %+v %v", w.Peers, s)
	}
}

func TestPersonalGatewayOnlyFromOwnerDevices(t *testing.T) {
	n := macGatewayNet(t)
	n.okErr(n.assertRoute("me", "me", "mac", behindGW...))
	for _, c := range []struct {
		name string
		src  op.Tag
	}{{"an area", tagOf("corp")}, {"another user", user(n, "W")}} {
		if err := n.allowVia("me", "me", c.src, user(n, "me"), behindGW...); err != ErrRight {
			t.Fatalf("Allow from %s to prefixes behind the owner's device: %v", c.name, err)
		}
	}
	n.okErr(n.allowVia("me", "me", tagOf("corp"), user(n, "me")))
	n.enrollDevice("A", "a", "a-mac", 5, "corp/mac")
	n.enrollDevice("A", "a", "a-phone", 6)
	n.okErr(n.assertRoute("A", "a", "a-mac", work))
	n.okErr(n.allowVia("A", "a", tagOf("corp"), tagOf("corp/mac"), work))
	n.okErr(n.allowVia("A", "a", user(n, "W"), tagOf("corp/mac"), work))
	tb := access.NewBuilder().Build(n.s, n.now)
	mac, srv, amac, aphone, laptop := n.fid("mac"), n.fid("srv"), n.fid("a-mac"), n.fid("a-phone"), n.fid("w-laptop")
	inside := [16]byte{10, 1, 2, 3}
	if !tb.Permitted(srv, mac, op.ProtoTCP, 22) {
		t.Fatal("an owner's Allow to its device itself from an area")
	}
	if tb.PermittedVia(srv, mac, &inside, 4, op.ProtoTCP, 22) || tb.PermittedVia(srv, amac, &inside, 4, op.ProtoTCP, 22) || tb.Linked(srv, amac) ||
		tb.PermittedVia(laptop, amac, &inside, 4, op.ProtoTCP, 22) || tb.Linked(laptop, amac) {
		t.Fatal("an area or another user reaches the networks behind a personal device")
	}
	n.okErr(n.allowVia("A", "a", user(n, "A"), tagOf("corp/mac"), work))
	tb = access.NewBuilder().Build(n.s, n.now)
	if !tb.PermittedVia(aphone, amac, &inside, 4, op.ProtoTCP, 443) || tb.PermittedVia(srv, amac, &inside, 4, op.ProtoTCP, 443) {
		t.Fatal("an Allow to a personal device's tag from the owner's devices")
	}
	if _, err := invFlows(n.s, n.now, tb); err != nil {
		t.Fatal(err)
	}
}
