package clientroute

import (
	"errors"
	"net/netip"

	"github.com/crn4/writ/agent/pf"
	"github.com/crn4/writ/agent/rtsock"
	"golang.org/x/sys/unix"
	"slices"
	"testing"
)

func TestTunnelRoutesWaitForTheChild(t *testing.T) {
	chosen := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	for _, c := range []struct {
		name string
		w    Want
		want []netip.Prefix
	}{
		{"unconfirmed exit", Want{Exit: true}, nil},
		{"unconfirmed routes", Want{Prefixes: chosen}, nil},
		{"exit", Want{Exit: true, Bound: true, V4: netip.MustParseAddr("100.64.0.9")}, exitHalves},
		{"exit without IPv4", Want{Exit: true, Bound: true}, exitHalves[2:]},
		{"routes", Want{Prefixes: chosen, Bound: true}, chosen},
		{"none", Want{Bound: true}, nil},
	} {
		if got := tunnelRoutes(&c.w); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestPfRulesShape(t *testing.T) {
	c := &Config{UID: 501, Interface: "utun", DNSPort: 53}
	chosen := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	if r, _ := pfRules(c, &Want{Prefixes: chosen}); r.Exit || !slices.Equal(r.Chosen, chosen) || r.Bridges != nil || r.Tun != "utun" {
		t.Fatalf("guard %+v", r)
	}
	if r, _ := pfRules(c, &Want{Exit: true, Prefixes: chosen}); !r.Exit || r.Chosen != nil {
		t.Fatalf("exit %+v", r)
	}
}

func TestKeepToken(t *testing.T) {
	refs := "TOKENS:\nPID Process TOKEN TIMESTAMP\n42 writ-agent 77 0 days\n"
	for _, c := range []struct {
		name           string
		enabled, saved bool
		token          string
		want           bool
	}{
		{"held", true, true, "77", true},
		{"pf turned off by another tool", false, true, "77", false},
		{"from another boot", true, false, "77", false},
		{"released by someone", true, true, "78", false},
	} {
		if got := keepToken(c.enabled, c.saved, refs, c.token); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestKillingNeedsEverything(t *testing.T) {
	on := "block drop out quick all\n"
	for _, c := range []struct {
		name   string
		st     pf.Status
		loaded string
		want   bool
	}{
		{"enforced", pf.Status{Enabled: true, Filter: true, Rdr: true}, on, true},
		{"pf off", pf.Status{Filter: true, Rdr: true}, on, false},
		{"anchor not evaluated", pf.Status{Enabled: true}, on, false},
		{"no kill switch", pf.Status{Enabled: true, Filter: true, Rdr: true}, "pass quick on lo0 all no state\n", false},
	} {
		if got := killing(c.st, c.loaded); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestUnknownChoiceKeepsTheKillSwitch(t *testing.T) {
	pinned := &Want{V4: netip.MustParseAddr("100.64.0.9"), Link: 7}
	if w := keepKilling(pinned, "pass quick on lo0 all no state\nblock drop out quick all\n"); !w.Exit || w.V4 != pinned.V4 || w.Link != 7 || w.Bound {
		t.Fatalf("a kill switch that survived the agent was dropped: %+v", w)
	}
	if w := keepKilling(pinned, "pass quick on lo0 all no state\n"); w.Exit {
		t.Fatal("a kill switch appeared from nothing")
	}
}

func TestVirtualMembers(t *testing.T) {
	for _, c := range []struct {
		name, out string
		want      bool
	}{
		{"vmnet", "bridge100: flags=8a63<UP>\n\tmember: vmenet0 flags=20803<LEARNING>\n\tmember: vmenet1 flags=3<LEARNING>\n", true},
		{"internet sharing to ethernet", "bridge100: flags=8a63<UP>\n\tmember: vmenet0 flags=3<LEARNING>\n\tmember: en1 flags=3<LEARNING>\n", false},
		{"thunderbolt", "bridge0: flags=8863<UP>\n\tmember: en1 flags=3<LEARNING>\n", false},
		{"no members", "bridge101: flags=8863<UP>\n", false},
	} {
		if got := VirtualMembers(c.out); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestForeignRouteIsAConflict(t *testing.T) {
	p := netip.MustParsePrefix("0.0.0.0/1")
	if err := added(p, unix.EEXIST); !errors.Is(err, ErrConflict) {
		t.Fatalf("another route on a chosen prefix passed silently: %v", err)
	}
	if added(p, nil) != nil || !errors.Is(added(p, unix.EPERM), unix.EPERM) {
		t.Fatal("other results changed")
	}
}

func TestSettledHalvesFollowTheLoadedFamilies(t *testing.T) {
	v4 := pf.Rules{Tun: "utun7", Child: 501, Network: netip.MustParsePrefix("fd01:203:405::/48"), V4: netip.MustParseAddr("100.64.0.9"),
		V6: netip.MustParseAddr("fd01:203:405::9"), Exit: true, DNSPort: 53}
	v6 := v4
	v6.V4 = netip.Addr{}
	if got := settledHalves(v4.Text()); !slices.Equal(got, exitHalves) {
		t.Fatalf("with IPv4: %v", got)
	}
	if got := settledHalves(v6.Text()); !slices.Equal(got, exitHalves[2:]) {
		t.Fatalf("without IPv4 the exit never settles: %v", got)
	}
}

func TestScopedDefaultsOnlyWithTunnelRoutes(t *testing.T) {
	have := []rtsock.Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Index: 5, Gateway: true, Via: netip.MustParseAddr("192.168.0.1")}}
	if got := scopedFor(nil, have); got != nil {
		t.Fatalf("scoped defaults without client routes: %v", got)
	}
	if got := scopedFor([]netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, have); len(got) != 1 || got[0].Index != 5 || !got[0].Scoped {
		t.Fatalf("no scoped default under client routes: %v", got)
	}
}

func TestStatusHookedNeedsRdrOnlyForExit(t *testing.T) {
	s := pf.Status{Enabled: true, Filter: true}
	if !s.Hooked(false) || s.Hooked(true) || (pf.Status{Rdr: true}).Hooked(false) {
		t.Fatal("hooked")
	}
}

func TestSettledOnOneLiveTunnel(t *testing.T) {
	a, b := netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("10.2.0.0/16")
	ours := func(p netip.Prefix, i int) rtsock.Route {
		return rtsock.Route{Prefix: p, Index: i, Static: true, Ours: true}
	}
	up := func(i int) bool { return i == 9 }
	for _, c := range []struct {
		name string
		have []rtsock.Route
		want bool
	}{
		{"both on the tunnel", []rtsock.Route{ours(a, 9), ours(b, 9)}, true},
		{"one left on an old tunnel", []rtsock.Route{ours(a, 9), ours(b, 8)}, false},
		{"all on a tunnel that is gone", []rtsock.Route{ours(a, 8), ours(b, 8)}, false},
		{"the first on a tunnel that is gone", []rtsock.Route{ours(a, 8), ours(b, 9)}, false},
		{"one missing", []rtsock.Route{ours(a, 9)}, false},
		{"a scoped default is not a tunnel route", []rtsock.Route{ours(a, 9), {Prefix: b, Index: 9, Ours: true, Scoped: true}}, false},
	} {
		if got := onOneTunnel([]netip.Prefix{a, b}, c.have, up); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
