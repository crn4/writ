package rtsock

import (
	"net/netip"
	"slices"
)

type Route struct {
	Prefix  netip.Prefix
	Index   int
	Static  bool
	Gateway bool
	Scoped  bool
	Ours    bool
	Via     netip.Addr
	Zone    int
}

func Ours(have []Route, index int) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range have {
		if r.Ours && !r.Scoped && r.Index == index {
			out = append(out, r.Prefix)
		}
	}
	return out
}

func Plan(want []netip.Prefix, index int, have []Route) (add, del []netip.Prefix) {
	ours := Ours(have, index)
	for _, p := range want {
		if !slices.Contains(ours, p) {
			add = append(add, p)
		}
	}
	for _, p := range ours {
		if !slices.Contains(want, p) {
			del = append(del, p)
		}
	}
	return add, del
}

func Primary(have []Route, v6 bool) (int, bool) {
	for _, r := range have {
		if r.Prefix.Bits() == 0 && r.Prefix.Addr().Is6() == v6 && r.Gateway && !r.Scoped && r.Index > 0 {
			return r.Index, true
		}
	}
	return 0, false
}

func OwnScoped(have []Route) []Route {
	var out []Route
	for _, r := range have {
		if r.Ours && r.Scoped && r.Prefix.Bits() == 0 {
			out = append(out, r)
		}
	}
	return out
}

func WantScoped(have []Route) []Route {
	var out []Route
	for _, v6 := range []bool{false, true} {
		for _, r := range have {
			if r.Prefix.Bits() == 0 && r.Prefix.Addr().Is6() == v6 && r.Gateway && !r.Scoped && r.Index > 0 && r.Via.IsValid() {
				out = append(out, Route{Prefix: r.Prefix, Index: r.Index, Gateway: true, Scoped: true, Ours: true, Static: true, Via: r.Via, Zone: r.Zone})
				break
			}
		}
	}
	return out
}

func same(a, b *Route) bool {
	return a.Prefix == b.Prefix && a.Index == b.Index && a.Via == b.Via && (a.Zone == b.Zone || a.Zone == 0 || b.Zone == 0)
}

func Displaced(add, del []Route) (first, last []Route) {
	for _, d := range del {
		if slices.ContainsFunc(add, func(a Route) bool { return a.Prefix == d.Prefix && a.Index == d.Index }) {
			first = append(first, d)
		} else {
			last = append(last, d)
		}
	}
	return first, last
}

func PlanScoped(want, have []Route) (add, del []Route) {
	own := OwnScoped(have)
	for i := range want {
		if !slices.ContainsFunc(own, func(r Route) bool { return same(&r, &want[i]) }) {
			add = append(add, want[i])
		}
	}
	for i := range own {
		if !slices.ContainsFunc(want, func(r Route) bool { return same(&r, &own[i]) }) {
			del = append(del, own[i])
		}
	}
	return add, del
}

func Abandoned(del, have []Route) (handover, drop []Route) {
	for _, d := range del {
		if p, ok := Primary(have, d.Prefix.Addr().Is6()); ok && p != d.Index {
			handover = append(handover, d)
		} else {
			drop = append(drop, d)
		}
	}
	return handover, drop
}
