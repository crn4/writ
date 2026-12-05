package gateway

import (
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
)

func FuzzParseAndPropose(f *testing.F) {
	f.Add(fixture(f, "netstat.txt"), fixture(f, "scutil.txt"), fixture(f, "ifconfig.txt"), "utun9")
	f.Add([]byte(scopedRoutes), fixture(f, "scutil-scoped.txt"), fixture(f, "ifconfig.txt"), "utun6")
	f.Add([]byte("Destination Gateway Flags Netif\n10/8 x UGSc utun4\n10/8 x UGSc utun4\n10.1/16 x UGSc utun5\n"),
		[]byte("resolver #1\n  nameserver[0] : ::ffff:10.0.0.53\n\n  port : 54\n"), []byte("a b: flags\n\tinet 10.0.0.1\n"), "utun5")
	f.Fuzz(func(t *testing.T, netstat, scutil, ifconfig []byte, own string) {
		routes := ParseNetstat(netstat)
		for _, r := range routes {
			if !r.Prefix.Addr().Is4() || r.Prefix.Masked() != r.Prefix || r.Ifc == "" || strings.ContainsAny(r.Ifc, " \t\n") {
				t.Fatalf("a parsed route %v@%q", r.Prefix, r.Ifc)
			}
		}
		resolvers := ParseScutil(scutil)
		for _, r := range resolvers {
			for _, a := range r.Servers {
				if !a.IsValid() || a.Is4In6() {
					t.Fatalf("a parsed nameserver %v", a)
				}
			}
		}
		for name, as := range ParseIfconfig(ifconfig) {
			if name == "" || strings.ContainsAny(name, " \t:") || len(as) == 0 {
				t.Fatalf("a parsed interface %q %v", name, as)
			}
			if TunnelOf(map[string][]netip.Addr{name: as}, as[0]) != name {
				t.Fatalf("the tunnel of %v", as[0])
			}
		}
		p := Propose(routes, own, resolvers, testULA)
		prefixes, dns, err := p.Fact()
		if err != nil {
			t.Fatalf("the proposal is not a fact: %v", err)
		}
		if !authz.RouteDNS(prefixes, dns, testULA) {
			t.Fatalf("the chain refuses the DNS servers %v of the networks %v", p.DNS, p.Routes)
		}
		eligible := slices.ContainsFunc(routes, func(r VPNRoute) bool {
			return vpnName(r.Ifc) && r.Ifc != own && !holdsReserved(r.Prefix)
		})
		if eligible != (len(p.Routes) > 0) {
			t.Fatalf("routes %v proposed from %v", p.Routes, routes)
		}
		for i, r := range p.Routes {
			if !vpnName(r.Ifc) || r.Ifc == own || !slices.Contains(routes, r) {
				t.Fatalf("a proposed route %v@%s", r.Prefix, r.Ifc)
			}
			for _, o := range p.Routes[:i] {
				if o.Prefix.Overlaps(r.Prefix) {
					t.Fatalf("overlapping routes %v and %v", o.Prefix, r.Prefix)
				}
			}
		}
		if len(p.DNS) > op.MaxDNS {
			t.Fatalf("%d DNS servers", len(p.DNS))
		}
		for i, a := range p.DNS {
			if !a.Is4() || !throughOffered(routes, p.Routes, a) || slices.Contains(p.DNS[:i], a) || slices.Contains(p.Dropped, a) {
				t.Fatalf("a proposed DNS server %v", a)
			}
		}
		for _, a := range p.Dropped {
			if a.IsLoopback() {
				t.Fatalf("a loopback server left out: %v", a)
			}
		}
		reversed := slices.Clone(routes)
		slices.Reverse(reversed)
		if q := Propose(reversed, own, resolvers, testULA); !reflect.DeepEqual(q, p) {
			t.Fatalf("the proposal depends on the order of routes: %+v and %+v", p, q)
		}
	})
}
