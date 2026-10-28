package clientroute

import (
	"net/netip"
	"slices"
	"time"

	"github.com/crn4/writ/agent/rtnl"
)

const (
	tunnelMetric  = 100
	blockedMetric = 1 << 30
)

type Config struct {
	Table    uint32
	Priority uint32
	UID      uint32
	State    string
	Root     string
	Timeout  time.Duration
}

type Want struct {
	Prefixes []netip.Prefix
	Link     uint32
	V6, V4   netip.Addr
}

type Ops struct {
	AddRules  []rtnl.Rule
	AddRoutes []rtnl.Route
	DelRoutes []rtnl.Route
	DelRules  []rtnl.Rule
}

func (o *Ops) Empty() bool {
	return len(o.AddRules)+len(o.AddRoutes)+len(o.DelRoutes)+len(o.DelRules) == 0
}

func wantedRules(c *Config, w *Want) []rtnl.Rule {
	if len(w.Prefixes) == 0 {
		return nil
	}
	r := rtnl.Rule{Priority: c.Priority, Table: c.Table, UIDs: true, UIDStart: c.UID, UIDEnd: c.UID, Invert: true}
	v6 := r
	v6.V6 = true
	return []rtnl.Rule{r, v6}
}

func wantedRoutes(c *Config, w *Want) []rtnl.Route {
	var out []rtnl.Route
	for _, p := range w.Prefixes {
		out = append(out, rtnl.Route{Dst: p, Table: c.Table, Metric: blockedMetric, Unreachable: true})
		src := w.V4
		if p.Addr().Is6() {
			src = w.V6
		}
		if w.Link != 0 && src.IsValid() {
			out = append(out, rtnl.Route{Dst: p, Table: c.Table, Metric: tunnelMetric, Oif: w.Link, Src: src})
		}
	}
	return out
}

func sameRoute(a, b *rtnl.Route) bool {
	if a.Dst != b.Dst || a.Table != b.Table || a.Metric != b.Metric || a.Unreachable != b.Unreachable {
		return false
	}
	return a.Unreachable || a.Oif == b.Oif && a.Src == b.Src
}

func sameKey(a, b *rtnl.Route) bool {
	return a.Dst == b.Dst && a.Table == b.Table && a.Metric == b.Metric
}

func Plan(c *Config, w *Want, routes []rtnl.Route, rules []rtnl.Rule) Ops {
	var o Ops
	wantRules, wantRoutes := wantedRules(c, w), wantedRoutes(c, w)
	var ours []rtnl.Rule
	for _, r := range rules {
		if r.Table == c.Table {
			ours = append(ours, r)
		}
	}
	for _, r := range wantRules {
		if !slices.Contains(ours, r) {
			o.AddRules = append(o.AddRules, r)
		}
	}
	for _, r := range ours {
		if !slices.Contains(wantRules, r) {
			o.DelRules = append(o.DelRules, r)
		}
	}
	var mine []rtnl.Route
	for _, r := range routes {
		if r.Table == c.Table {
			mine = append(mine, r)
		}
	}
	for i := range wantRoutes {
		if !slices.ContainsFunc(mine, func(r rtnl.Route) bool { return sameRoute(&r, &wantRoutes[i]) }) {
			o.AddRoutes = append(o.AddRoutes, wantRoutes[i])
		}
	}
	for i := range mine {
		replaced := slices.ContainsFunc(o.AddRoutes, func(r rtnl.Route) bool { return sameKey(&r, &mine[i]) })
		if !replaced && !slices.ContainsFunc(wantRoutes, func(r rtnl.Route) bool { return sameRoute(&r, &mine[i]) }) {
			o.DelRoutes = append(o.DelRoutes, mine[i])
		}
	}
	return o
}

func blocking(c *Config, prefixes []netip.Prefix, routes []rtnl.Route, rules []rtnl.Rule) bool {
	o := Plan(c, &Want{Prefixes: prefixes}, routes, rules)
	if len(o.AddRules)+len(o.DelRules) != 0 {
		return false
	}
	for _, r := range o.AddRoutes {
		if r.Unreachable {
			return false
		}
	}
	for _, r := range o.DelRoutes {
		if r.Unreachable {
			return false
		}
	}
	return true
}
