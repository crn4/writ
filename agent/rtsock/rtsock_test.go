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

func TestScopedDefaults(t *testing.T) {
	pp, pa := netip.MustParsePrefix, netip.MustParseAddr
	gw4, gw6 := pa("192.168.0.1"), pa("fe80::1")
	have := []Route{
		{Prefix: pp("0.0.0.0/1"), Index: 9, Static: true, Ours: true},
		{Prefix: pp("0.0.0.0/0"), Index: 7, Gateway: true, Scoped: true, Via: pa("10.0.0.1")},
		{Prefix: pp("0.0.0.0/0"), Index: 5, Gateway: true, Via: gw4},
		{Prefix: pp("::/0"), Index: 5, Gateway: true, Via: gw6, Zone: 5},
		{Prefix: pp("0.0.0.0/0"), Index: 4, Gateway: true, Scoped: true, Ours: true, Via: pa("192.168.9.1")},
	}
	want := WantScoped(have)
	if len(want) != 2 || want[0].Index != 5 || want[0].Via != gw4 || !want[0].Scoped || !want[0].Ours || want[1].Via != gw6 || want[1].Zone != 5 {
		t.Fatalf("want %+v", want)
	}
	add, del := PlanScoped(want, have)
	if len(add) != 2 || len(del) != 1 || del[0].Index != 4 {
		t.Fatalf("add %+v del %+v", add, del)
	}
	have = append(have, add...)
	if add, del := PlanScoped(want, have); len(add) != 0 || len(del) != 1 {
		t.Fatalf("installed: add %+v del %+v", add, del)
	}
	if add, del := PlanScoped(nil, have); len(add) != 0 || len(del) != 3 {
		t.Fatalf("lifted: add %+v del %+v", add, del)
	}
	if got := Ours(have, 5); len(got) != 0 {
		t.Fatalf("scoped defaults counted as tunnel routes: %v", got)
	}
	if _, ok := Primary(have, false); !ok {
		t.Fatal("primary lost")
	}
	if i, _ := Primary(have, false); i != 5 {
		t.Fatalf("a scoped default became the primary: %d", i)
	}
}

func TestDisplaced(t *testing.T) {
	pp, pa := netip.MustParsePrefix, netip.MustParseAddr
	old := Route{Prefix: pp("0.0.0.0/0"), Index: 5, Via: pa("192.168.0.1")}
	other := Route{Prefix: pp("0.0.0.0/0"), Index: 7, Via: pa("10.0.0.1")}
	add := []Route{{Prefix: pp("0.0.0.0/0"), Index: 5, Via: pa("192.168.0.254")}}
	first, last := Displaced(add, []Route{old, other})
	if len(first) != 1 || first[0] != old || len(last) != 1 || last[0] != other {
		t.Fatalf("a new router on the same interface left the old route in the way: %v %v", first, last)
	}
}

func TestAbandonedScopedDefaultsGoToTheSystem(t *testing.T) {
	pp, pa := netip.MustParsePrefix, netip.MustParseAddr
	have := []Route{{Prefix: pp("0.0.0.0/0"), Index: 7, Gateway: true, Via: pa("10.0.0.1")}}
	old := Route{Prefix: pp("0.0.0.0/0"), Index: 5, Gateway: true, Scoped: true, Ours: true, Via: pa("192.168.0.1")}
	same := Route{Prefix: pp("0.0.0.0/0"), Index: 7, Gateway: true, Scoped: true, Ours: true, Via: pa("10.0.0.1")}
	handover, drop := Abandoned([]Route{old, same}, have)
	if len(handover) != 1 || handover[0] != old || len(drop) != 1 || drop[0] != same {
		t.Fatalf("handover %v drop %v", handover, drop)
	}
}

func TestScopedZoneFromADumpWithoutOne(t *testing.T) {
	pp, pa := netip.MustParsePrefix, netip.MustParseAddr
	want := []Route{{Prefix: pp("::/0"), Index: 5, Gateway: true, Scoped: true, Ours: true, Via: pa("fe80::1"), Zone: 5}}
	have := []Route{{Prefix: pp("::/0"), Index: 5, Gateway: true, Scoped: true, Ours: true, Via: pa("fe80::1")}}
	if add, del := PlanScoped(want, have); len(add)+len(del) != 0 {
		t.Fatalf("an installed route replaced again because the dump left out its zone: %v %v", add, del)
	}
}
