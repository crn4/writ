package clientroute

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/crn4/writ/agent/rtnl"
)

var cfg = Config{Table: 0x7772, Priority: 5100, UID: 991, Interface: "writ0"}

func p(s string) netip.Prefix { return netip.MustParsePrefix(s) }

var (
	v6 = netip.MustParseAddr("fd01:203:405::9")
	v4 = netip.MustParseAddr("100.64.0.9")
)

func blocked(s string) rtnl.Route {
	return rtnl.Route{Dst: p(s), Table: cfg.Table, Metric: blockedMetric, Unreachable: true}
}

func tunneled(s string, src netip.Addr) rtnl.Route {
	return rtnl.Route{Dst: p(s), Table: cfg.Table, Metric: tunnelMetric, Oif: 7, Src: src}
}

func rules() []rtnl.Rule {
	r := rtnl.Rule{Priority: 5100, Table: cfg.Table, UIDs: true, UIDStart: 991, UIDEnd: 991, Invert: true}
	r6 := r
	r6.V6 = true
	return []rtnl.Rule{r, r6}
}

func TestPlanFromNothing(t *testing.T) {
	w := Want{Prefixes: []netip.Prefix{p("10.1.0.0/16"), p("2001:db8::/32")}}
	o := Plan(&cfg, &w, nil, nil)
	if len(o.AddRules) != 2 || len(o.AddRoutes) != 2 || len(o.DelRoutes)+len(o.DelRules) != 0 {
		t.Fatalf("before the tunnel: %+v", o)
	}
	for _, r := range o.AddRoutes {
		if !r.Unreachable {
			t.Fatalf("a tunnel route before the tunnel exists: %+v", r)
		}
	}
	for _, r := range o.AddRules {
		if !r.Invert || r.UIDStart != 991 || r.UIDEnd != 991 || r.Table != cfg.Table || r.Priority != 5100 {
			t.Fatalf("rule %+v", r)
		}
	}
	w.Link = 7
	o = Plan(&cfg, &w, []rtnl.Route{blocked("10.1.0.0/16"), blocked("2001:db8::/32")}, rules())
	if !slices.Equal(o.AddRoutes, []rtnl.Route{tunneled("10.1.0.0/16", netip.Addr{}), tunneled("2001:db8::/32", netip.Addr{})}) || len(o.DelRoutes)+len(o.DelRules)+len(o.AddRules) != 0 {
		t.Fatalf("the tunnel is up, nothing pinned: replies to the child must pass the reverse-path check: %+v", o)
	}
	w.V6 = v6
	o = Plan(&cfg, &w, []rtnl.Route{blocked("10.1.0.0/16"), blocked("2001:db8::/32"), tunneled("10.1.0.0/16", netip.Addr{}), tunneled("2001:db8::/32", netip.Addr{})}, rules())
	if !slices.Equal(o.AddRoutes, []rtnl.Route{tunneled("2001:db8::/32", v6)}) || len(o.DelRoutes) != 0 {
		t.Fatalf("IPv6 pinned only: %+v", o)
	}
	w.V4 = v4
	o = Plan(&cfg, &w, []rtnl.Route{blocked("10.1.0.0/16"), blocked("2001:db8::/32"), tunneled("10.1.0.0/16", netip.Addr{}), tunneled("2001:db8::/32", v6)}, rules())
	if !slices.Equal(o.AddRoutes, []rtnl.Route{tunneled("10.1.0.0/16", v4)}) || len(o.DelRoutes) != 0 {
		t.Fatalf("IPv4 pinned: %+v", o)
	}
}

func TestPlanKeepsAndCleans(t *testing.T) {
	w := Want{Prefixes: []netip.Prefix{p("10.1.0.0/16")}, Link: 7, V4: v4, V6: v6}
	have := []rtnl.Route{blocked("10.1.0.0/16"), tunneled("10.1.0.0/16", v4), blocked("10.9.0.0/16"), tunneled("10.9.0.0/16", v4),
		{Dst: p("10.1.0.0/16"), Table: 254, Metric: 0, Oif: 2}, {Dst: p("::/0"), Table: 254, Oif: 2}}
	stale := rtnl.Rule{Priority: 4000, Table: cfg.Table}
	other := rtnl.Rule{Priority: 32766, Table: 254}
	o := Plan(&cfg, &w, have, append(rules(), stale, other))
	if len(o.AddRoutes)+len(o.AddRules) != 0 || len(o.DelRoutes) != 2 || len(o.DelRules) != 1 || o.DelRules[0] != stale {
		t.Fatalf("%+v", o)
	}
	for _, r := range o.DelRoutes {
		if r.Dst != p("10.9.0.0/16") {
			t.Fatalf("deleted %+v", r)
		}
	}
	if o := Plan(&cfg, &w, have[:2], rules()); !o.Empty() {
		t.Fatalf("a settled state changed: %+v", o)
	}
	cleared := Plan(&cfg, &Want{}, have, append(rules(), other))
	if len(cleared.DelRules) != 2 || len(cleared.DelRoutes) != 4 || len(cleared.AddRoutes)+len(cleared.AddRules) != 0 {
		t.Fatalf("clearing: %+v", cleared)
	}
}

func TestPlanReplacesSource(t *testing.T) {
	w := Want{Prefixes: []netip.Prefix{p("10.1.0.0/16")}, Link: 7, V4: v4}
	old := tunneled("10.1.0.0/16", netip.MustParseAddr("100.64.0.1"))
	o := Plan(&cfg, &w, []rtnl.Route{blocked("10.1.0.0/16"), old}, rules())
	if len(o.AddRoutes) != 1 || len(o.DelRoutes) != 0 {
		t.Fatalf("a changed source must be replaced in place, not deleted after: %+v", o)
	}
	w.Link = 8
	moved := Plan(&cfg, &w, []rtnl.Route{blocked("10.1.0.0/16"), tunneled("10.1.0.0/16", v4)}, rules())
	if len(moved.AddRoutes) != 1 || moved.AddRoutes[0].Oif != 8 || len(moved.DelRoutes) != 0 {
		t.Fatalf("a new link: %+v", moved)
	}
}

func TestPlanUnreachableIgnoresLink(t *testing.T) {
	w := Want{Prefixes: []netip.Prefix{p("2001:db8::/32")}}
	kernel := blocked("2001:db8::/32")
	kernel.Oif = 1
	if o := Plan(&cfg, &w, []rtnl.Route{kernel}, rules()); !o.Empty() {
		t.Fatalf("an unreachable route reported on lo was replaced: %+v", o)
	}
}

func TestRPFilter(t *testing.T) {
	dir := t.TempDir()
	c := cfg
	c.Root, c.State = dir, filepath.Join(dir, "state")
	path := c.path()
	os.MkdirAll(filepath.Dir(path), 0o755)
	set := func(v string) { os.WriteFile(path, []byte(v+"\n"), 0o644) }
	get := func() string { v, _ := read(path); return v }
	set("1")
	if err := loosen(&c); err != nil || get() != "2" {
		t.Fatalf("strict: %v %s", err, get())
	}
	if err := loosen(&c); err != nil || get() != "2" {
		t.Fatal("again")
	}
	if v, ok, _ := saved(c.State); !ok || v != "1" {
		t.Fatalf("saved %q %v", v, ok)
	}
	if err := restore(&c); err != nil || get() != "1" {
		t.Fatalf("restored %v %s", err, get())
	}
	if _, ok, _ := saved(c.State); ok {
		t.Fatal("state kept after restoring")
	}
	set("0")
	if err := loosen(&c); err != nil || get() != "2" {
		t.Fatal("rp_filter off was not raised to loose: an interface may still be strict")
	}
	if err := restore(&c); err != nil || get() != "0" {
		t.Fatalf("restored %s", get())
	}
	set("2")
	if err := loosen(&c); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := saved(c.State); ok {
		t.Fatal("saved without a change")
	}
	set("1")
	loosen(&c)
	set("0")
	if err := restore(&c); err != nil || get() != "0" {
		t.Fatal("restored over the admin's later value")
	}
	if err := restore(&c); err != nil {
		t.Fatal(err)
	}
}

func TestBlocking(t *testing.T) {
	ps := []netip.Prefix{p("10.1.0.0/16")}
	have := []rtnl.Route{blocked("10.1.0.0/16"), tunneled("10.1.0.0/16", v4)}
	if !blocking(&cfg, ps, have, rules()) {
		t.Fatal("a settled table")
	}
	if blocking(&cfg, ps, have[1:], rules()) {
		t.Fatal("a chosen prefix without its unreachable route")
	}
	if blocking(&cfg, ps, have, rules()[:1]) {
		t.Fatal("a missing rule")
	}
	if blocking(&cfg, nil, have, rules()) {
		t.Fatal("a removed prefix still blocked")
	}
	if blocking(&cfg, ps, append(have, blocked("10.2.0.0/16")), rules()) {
		t.Fatal("a removed prefix still blocked next to a chosen one")
	}
	if !blocking(&cfg, nil, nil, nil) {
		t.Fatal("an empty table")
	}
}

func TestPlanExitSourceRules(t *testing.T) {
	w := Want{Prefixes: []netip.Prefix{p("0.0.0.0/0"), p("::/0")}, Exit: true, V4: v4, V6: v6}
	o := Plan(&cfg, &w, nil, nil)
	var from, back []rtnl.Rule
	for _, r := range o.AddRules {
		if r.Src.IsValid() {
			from = append(from, r)
		}
		if r.Iif != "" {
			back = append(back, r)
		}
	}
	if len(back) != 2 || back[0].Iif != "writ0" || back[0].Table != 254 || back[0].Priority != 5098 || !back[1].V6 {
		t.Fatalf("tunnel replies to main: %+v", back)
	}
	if len(from) != 2 || from[0].Src != netip.PrefixFrom(v4, 32) || from[1].Src != netip.PrefixFrom(v6, 128) || from[0].Priority != 5099 || from[1].V6 != true || from[0].Table != cfg.Table {
		t.Fatalf("source rules %+v", from)
	}
	all := append(append(rules(), from...), back...)
	if o := Plan(&cfg, &Want{Prefixes: w.Prefixes}, nil, all); len(o.DelRules) != 4 {
		t.Fatalf("leaving exit keeps source rules: %+v", o.DelRules)
	}
	have := []rtnl.Route{blocked("0.0.0.0/0"), blocked("::/0")}
	if !blocking(&cfg, w.Prefixes, have, all) {
		t.Fatal("source rules counted against a settled exit")
	}
	if o := Plan(&cfg, &Want{Prefixes: w.Prefixes, Exit: true, V4: v4}, nil, nil); len(o.AddRules) != 5 {
		t.Fatalf("a source rule for an unpinned family: %+v", o.AddRules)
	}
}

func TestPlanLocalBridges(t *testing.T) {
	w := Want{Prefixes: []netip.Prefix{p("0.0.0.0/0"), p("::/0")}, Exit: true, Local: []netip.Prefix{p("172.17.0.0/16"), p("fd00:d0c::/64")}}
	o := Plan(&cfg, &w, nil, nil)
	var local []rtnl.Rule
	for _, r := range o.AddRules {
		if r.Dst.IsValid() {
			local = append(local, r)
		}
	}
	if len(local) != 2 || local[0].Dst != p("172.17.0.0/16") || local[0].Table != 254 || local[0].Priority != 5097 || !local[1].V6 {
		t.Fatalf("local bridge rules %+v", local)
	}
	if o := Plan(&cfg, &Want{}, nil, local); len(o.DelRules) != 2 {
		t.Fatalf("local bridge rules outlive the exit: %+v", o.DelRules)
	}
	if o := Plan(&cfg, &Want{Prefixes: []netip.Prefix{p("10.1.0.0/16")}, Local: w.Local}, nil, nil); len(o.AddRules) != 2 {
		t.Fatalf("local bridge rules without exit: %+v", o.AddRules)
	}
}

func TestPlanLeavesForeignMainRules(t *testing.T) {
	admin := []rtnl.Rule{{Iif: "writ0", Priority: cfg.Priority - 2, Table: mainTable}, {Dst: p("192.168.7.0/24"), Priority: cfg.Priority - 3, Table: mainTable}}
	stale := rtnl.Rule{Dst: p("172.30.0.0/16"), Priority: cfg.Priority - 3, Table: mainTable, Proto: rulesProtocol}
	o := Plan(&cfg, &Want{Prefixes: []netip.Prefix{p("10.1.0.0/16")}}, nil, append(append(rules(), admin...), stale))
	for _, r := range o.DelRules {
		for _, a := range admin {
			if r == a {
				t.Fatalf("an admin's rule at the agent's priority was removed: %+v", r)
			}
		}
	}
	if len(o.DelRules) != 1 || o.DelRules[0] != stale {
		t.Fatalf("the agent's own stale rule kept: %+v", o.DelRules)
	}
}

func TestVirtualBridge(t *testing.T) {
	for _, c := range []struct {
		name            string
		physical, ports bool
		want            bool
	}{{"containers only", false, true, true}, {"a physical port", true, true, false}, {"no ports yet", false, false, false}} {
		if Virtual(c.physical, c.ports) != c.want {
			t.Errorf("%s: %v", c.name, !c.want)
		}
	}
}
