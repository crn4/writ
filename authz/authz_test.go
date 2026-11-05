package authz

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func TestCaps(t *testing.T) {
	corp, web, lab := path(t, "corp"), path(t, "corp", "web"), path(t, "lab")
	dev, deep := path(t, "corp", "dev"), path(t, "corp", "web", "x")
	raw := capsOf(t, capOf(t, op.ActEnroll, true, "corp"), capOf(t, op.ActRule, false, "corp", "web")).Bytes()
	cases := []struct {
		name string
		got  func(c *Caps) bool
		want bool
	}{
		{"has an action", func(c *Caps) bool { return c.Has(op.ActEnroll) }, true},
		{"has no other action", func(c *Caps) bool { return c.Has(op.ActGrant) }, false},
		{"covers a subtree", func(c *Caps) bool { return c.Covers(op.ActEnroll, dev) }, true},
		{"covers the subtree root", func(c *Caps) bool { return c.Covers(op.ActEnroll, corp) }, true},
		{"covers without paths when held", func(c *Caps) bool { return c.Covers(op.ActEnroll) }, true},
		{"covers nothing without the action", func(c *Caps) bool { return c.Covers(op.ActGrant) }, false},
		{"covers an exact path", func(c *Caps) bool { return c.Covers(op.ActRule, web) }, true},
		{"an exact path covers no child", func(c *Caps) bool { return c.Covers(op.ActRule, deep) }, false},
		{"covers no path outside", func(c *Caps) bool { return c.Covers(op.ActEnroll, lab) }, false},
		{"every path must be covered", func(c *Caps) bool { return c.Covers(op.ActEnroll, corp, lab) }, false},
		{"area and tags inside", func(c *Caps) bool { return c.CoversAll(op.ActEnroll, corp, paths(t, dev, web)) }, true},
		{"a tag outside", func(c *Caps) bool { return c.CoversAll(op.ActEnroll, corp, paths(t, dev, lab)) }, false},
		{"area outside", func(c *Caps) bool { return c.CoversAll(op.ActEnroll, lab, op.Paths{}) }, false},
		{"area of another action", func(c *Caps) bool { return c.CoversAll(op.ActRule, corp, op.Paths{}) }, false},
		{"area without the action", func(c *Caps) bool { return c.CoversAll(op.ActPool, corp, op.Paths{}) }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var c Caps
			c.Load(raw)
			if got := tc.got(&c); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCapsReload(t *testing.T) {
	enroll := capsOf(t, capOf(t, op.ActEnroll, true, "corp")).Bytes()
	pool := capsOf(t, capOf(t, op.ActPool, true, "lab")).Bytes()
	enrollLab := capsOf(t, capOf(t, op.ActEnroll, true, "lab")).Bytes()
	corp, lab := path(t, "corp"), path(t, "lab")
	steps := []struct {
		name          string
		raw           []byte
		enroll, pools bool
	}{
		{"first", enroll, true, false},
		{"same again", enroll, true, false},
		{"replaced", pool, false, true},
		{"garbage", []byte{0xff, 0x00}, false, false},
		{"empty", nil, false, false},
		{"back", enroll, true, false},
		{"same action elsewhere", enrollLab, false, false},
	}
	var c Caps
	for _, st := range steps {
		c.Load(st.raw)
		if c.Covers(op.ActEnroll, corp) != st.enroll || c.Covers(op.ActPool, lab) != st.pools {
			t.Fatalf("%s: enroll %v pool %v", st.name, c.Covers(op.ActEnroll, corp), c.Covers(op.ActPool, lab))
		}
		if c.Covers(op.ActEnroll, lab) != (st.name == "same action elsewhere") || c.Covers(op.ActPool, corp) {
			t.Fatalf("%s: an area leaked between loads", st.name)
		}
		want := 0
		if caps, err := op.ParseCaps(st.raw); err == nil {
			for cur := caps.Cursor(); cur.Next(); {
				want += cur.Cap().Area.Len()
			}
		}
		got := 0
		for _, items := range c.areas {
			got += len(items)
		}
		if got != want {
			t.Fatalf("%s: %d area items, want %d", st.name, got, want)
		}
	}
}

func TestRulesCaps(t *testing.T) {
	w := newWorld(t)
	a := w.subject("alice")
	corp, lab := path(t, "corp"), path(t, "lab")
	e1 := w.era(eraSpec{subject: a, issuer: state.NoEra, caps: capsOf(t, capOf(t, op.ActEnroll, true, "corp")), limit: 5})
	e2 := w.era(eraSpec{subject: a, issuer: state.NoEra, caps: capsOf(t, capOf(t, op.ActEnroll, true, "lab")), limit: 5})
	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"later era first", w.r.Caps(e2).Covers(op.ActEnroll, lab), true},
		{"earlier era", w.r.Caps(e1).Covers(op.ActEnroll, corp), true},
		{"eras do not share caps", w.r.Caps(e1).Covers(op.ActEnroll, lab), false},
		{"has", w.r.Caps(e2).Has(op.ActEnroll), true},
		{"has not", w.r.Caps(e2).Has(op.ActGrant), false},
		{"covers all", w.r.Caps(e1).CoversAll(op.ActEnroll, corp, op.Paths{}), true},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

func TestNetworkIPv4(t *testing.T) {
	cases := []struct {
		a    [4]byte
		want bool
	}{
		{[4]byte{100, 64, 0, 1}, true},
		{[4]byte{100, 127, 255, 255}, true},
		{[4]byte{100, 128, 0, 0}, false},
		{[4]byte{100, 63, 255, 255}, false},
		{[4]byte{10, 64, 0, 1}, false},
		{[4]byte{}, false},
	}
	for _, tc := range cases {
		if got := NetworkIPv4(tc.a); got != tc.want {
			t.Errorf("%v: got %v, want %v", tc.a, got, tc.want)
		}
	}
}

func prefix(size, bits uint8, addr ...byte) op.Prefix {
	p := op.Prefix{Size: size, Bits: bits}
	copy(p.Addr[:], addr)
	return p
}

func TestReservedRoute(t *testing.T) {
	network := [6]byte{0xfd, 1, 2, 3, 4, 5}
	cases := []struct {
		name string
		p    []op.Prefix
		want bool
	}{
		{"a LAN", []op.Prefix{prefix(4, 24, 192, 168, 1)}, false},
		{"none", nil, false},
		{"the network's /48", []op.Prefix{prefix(16, 48, 0xfd, 1, 2, 3, 4, 5)}, true},
		{"inside the network", []op.Prefix{prefix(16, 64, 0xfd, 1, 2, 3, 4, 5, 6, 7)}, true},
		{"wider than the network", []op.Prefix{prefix(16, 40, 0xfd, 1, 2, 3, 4)}, false},
		{"another ULA", []op.Prefix{prefix(16, 48, 0xfd, 1, 2, 3, 4, 6)}, false},
		{"loopback", []op.Prefix{prefix(4, 8, 127)}, true},
		{"a host in loopback", []op.Prefix{prefix(4, 32, 127, 0, 0, 1)}, true},
		{"multicast", []op.Prefix{prefix(4, 8, 239)}, true},
		{"link-local", []op.Prefix{prefix(4, 24, 169, 254, 1)}, true},
		{"the address range", []op.Prefix{prefix(4, 16, 100, 100)}, true},
		{"next to the address range", []op.Prefix{prefix(4, 16, 100, 128)}, false},
		{"a partial byte inside", []op.Prefix{prefix(4, 12, 100, 64)}, true},
		{"IPv6 loopback", []op.Prefix{{Addr: [16]byte{15: 1}, Size: 16, Bits: 128}}, true},
		{"IPv6 multicast", []op.Prefix{prefix(16, 16, 0xff, 2)}, true},
		{"IPv6 link-local", []op.Prefix{prefix(16, 64, 0xfe, 0x80)}, true},
		{"IPv6 link-local edge", []op.Prefix{prefix(16, 16, 0xfe, 0xc0)}, false},
		{"a v4 address size never matches v6", []op.Prefix{prefix(4, 8, 0xfd)}, false},
		{"one bad among good", []op.Prefix{prefix(4, 24, 192, 168, 1), prefix(4, 8, 127)}, true},
	}
	zero := [6]byte{0xfd}
	for _, tc := range []struct {
		name string
		p    op.Prefix
		want bool
	}{
		{"wider than a network of zeros", prefix(16, 16, 0xfd), false},
		{"inside a network of zeros", prefix(16, 56, 0xfd), true},
	} {
		ps, err := op.NewPrefixes(tc.p)
		if err != nil {
			t.Fatal(err)
		}
		if got := ReservedRoute(ps, zero); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps, err := op.NewPrefixes(tc.p...)
			if err != nil {
				t.Fatal(err)
			}
			if got := ReservedRoute(ps, network); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestRootThreshold(t *testing.T) {
	cases := []struct {
		threshold uint8
		keys      int
		want      bool
	}{{1, 1, true}, {1, 2, false}, {2, 3, true}, {2, 4, false}, {3, 4, true}, {0, 0, false}}
	for _, tc := range cases {
		if got := RootThreshold(tc.threshold, tc.keys); got != tc.want {
			t.Errorf("%d of %d: got %v, want %v", tc.threshold, tc.keys, got, tc.want)
		}
	}
}

func TestAnchorChange(t *testing.T) {
	set := func(vs ...byte) []state.Anchor {
		out := make([]state.Anchor, len(vs))
		for i, v := range vs {
			out[i].Validator = op.ValidatorKey{v}
		}
		return out
	}
	cases := []struct {
		name           string
		start, cur     []state.Anchor
		removed, added int
		want           bool
	}{
		{"one of four", set(1, 2, 3, 4), set(1, 2, 3, 4), 1, 0, true},
		{"two of four", set(1, 2, 3, 4), set(1, 2, 3, 4), 1, 1, false},
		{"earlier in the block counts", set(1, 2, 3, 4), set(1, 2, 3, 5), 0, 0, false},
		{"one of seven after one", set(1, 2, 3, 4, 5, 6, 7), set(1, 2, 3, 4, 5, 6), 0, 1, true},
		{"a third", set(1, 2, 3), set(1, 2, 3), 1, 0, false},
		{"nothing changes", set(1), set(1), 0, 0, true},
	}
	for _, tc := range cases {
		if got := AnchorChange(tc.start, tc.cur, tc.removed, tc.added); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestInviteTerms(t *testing.T) {
	w := newWorld(t)
	p := w.s.Params()
	cases := []struct {
		name string
		b    op.Invite
		want bool
	}{
		{"usual", op.Invite{Enrollments: 1, Expiry: now + day}, true},
		{"no enrollments", op.Invite{Expiry: now + day}, false},
		{"expired", op.Invite{Enrollments: 1, Expiry: now}, false},
		{"in the past", op.Invite{Enrollments: 1, Expiry: now - 1}, false},
		{"longest expiry", op.Invite{Enrollments: 1, Expiry: now + p.InviteMaxExpiry}, true},
		{"too long", op.Invite{Enrollments: 1, Expiry: now + p.InviteMaxExpiry + 1}, false},
		{"longest node lifetime", op.Invite{Enrollments: 1, Expiry: now + day, NodeLifetime: p.NodeLifetimeMax}, true},
		{"node lifetime too long", op.Invite{Enrollments: 1, Expiry: now + day, NodeLifetime: p.NodeLifetimeMax + 1}, false},
	}
	for _, tc := range cases {
		if got := w.r.InviteTerms(&tc.b, now); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestGrantTerm(t *testing.T) {
	for _, tc := range []struct {
		term uint64
		want bool
	}{{now + 1, true}, {now, false}, {0, false}} {
		if got := GrantTerm(&op.Grant{Term: tc.term}, now); got != tc.want {
			t.Errorf("term %d: got %v, want %v", tc.term, got, tc.want)
		}
	}
}
