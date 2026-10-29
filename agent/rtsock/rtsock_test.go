package rtsock

import (
	"net/netip"
	"slices"
	"testing"
)

func TestPlan(t *testing.T) {
	pp := netip.MustParsePrefix
	have := []Route{
		{Prefix: pp("0.0.0.0/1"), Index: 9, Static: true, Ours: true},
		{Prefix: pp("10.1.0.0/16"), Index: 9, Static: true, Ours: true},
		{Prefix: pp("10.2.0.0/16"), Index: 4, Static: true, Ours: true},
		{Prefix: pp("10.3.0.0/16"), Index: 9},
		{Prefix: pp("10.4.0.0/16"), Index: 9, Static: true},
	}
	for _, c := range []struct {
		name     string
		want     []netip.Prefix
		add, del []netip.Prefix
	}{
		{"same", []netip.Prefix{pp("0.0.0.0/1"), pp("10.1.0.0/16")}, nil, nil},
		{"none", nil, nil, []netip.Prefix{pp("0.0.0.0/1"), pp("10.1.0.0/16")}},
		{"others untouched", []netip.Prefix{pp("10.2.0.0/16"), pp("10.3.0.0/16"), pp("10.4.0.0/16")},
			[]netip.Prefix{pp("10.2.0.0/16"), pp("10.3.0.0/16"), pp("10.4.0.0/16")}, []netip.Prefix{pp("0.0.0.0/1"), pp("10.1.0.0/16")}},
		{"add v6", []netip.Prefix{pp("0.0.0.0/1"), pp("10.1.0.0/16"), pp("::/1")}, []netip.Prefix{pp("::/1")}, nil},
	} {
		add, del := Plan(c.want, 9, have)
		if !slices.Equal(add, c.add) || !slices.Equal(del, c.del) {
			t.Errorf("%s: add %v del %v, want %v %v", c.name, add, del, c.add, c.del)
		}
	}
}

func TestPrimary(t *testing.T) {
	pp := netip.MustParsePrefix
	have := []Route{
		{Prefix: pp("0.0.0.0/1"), Index: 9, Static: true},
		{Prefix: pp("0.0.0.0/0"), Index: 7, Gateway: true, Scoped: true},
		{Prefix: pp("0.0.0.0/0"), Index: 5, Gateway: true},
		{Prefix: pp("::/0"), Index: 6, Gateway: true},
	}
	for _, c := range []struct {
		v6   bool
		want int
		ok   bool
	}{{false, 5, true}, {true, 6, true}} {
		if i, ok := Primary(have, c.v6); i != c.want || ok != c.ok {
			t.Errorf("v6=%v: %d %v", c.v6, i, ok)
		}
	}
	if _, ok := Primary(have[:2], false); ok {
		t.Error("a scoped default or a half default counted as the primary interface")
	}
}
