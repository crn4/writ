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
}

func Ours(have []Route, index int) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range have {
		if r.Ours && r.Index == index {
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
