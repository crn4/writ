package gateway

import (
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/params"
)

const fixtureNode = "fd51:7a2e:90c4:a4c0:22f8:7b79:3f60:a86c"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func prefixStrings(rs []VPNRoute) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Prefix.String() + "@" + r.Ifc
	}
	return out
}

func TestParseNetstat(t *testing.T) {
	rs := ParseNetstat(fixture(t, "netstat.txt"))
	got := prefixStrings(rs)
	for _, want := range []string{"0.0.0.0/0@en0", "10.0.0.0/8@utun8", "203.0.113.150/31@utun8", "100.64.0.0/10@utun9", "100.64.0.10/32@utun9",
		"127.0.0.0/8@lo0", "169.254.0.0/16@en0", "172.24.0.0/14@utun8", "192.168.0.0/24@en0", "192.168.168.0/22@utun8", "192.168.168.1/32@utun8"} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	for _, r := range got {
		if strings.HasPrefix(r, "192.168.0.20/") || strings.HasPrefix(r, "224.0.0.251/") || strings.HasPrefix(r, "169.254.169.254/") {
			t.Errorf("a cloned, link-layer or multicast entry: %s", r)
		}
	}
	for _, c := range []struct {
		in   string
		host bool
		want string
	}{
		{"10", false, "10.0.0.0/8"}, {"172.24/14", false, "172.24.0.0/14"}, {"192.168.0", false, "192.168.0.0/24"},
		{"192.168.168.1", true, "192.168.168.1/32"}, {"192.168.128.1/32", false, "192.168.128.1/32"},
	} {
		if p, ok := netstatPrefix(c.in, c.host); !ok || p.String() != c.want {
			t.Errorf("%s: %v %v", c.in, p, ok)
		}
	}
	for _, bad := range []string{"10.0.0.1/8", "1.2.3.4.5", "300", "10/33", "fe80::1", "link#4"} {
		if p, ok := netstatPrefix(bad, false); ok {
			t.Errorf("%s accepted as %v", bad, p)
		}
	}
}

func TestParseScutilAndIfconfig(t *testing.T) {
	rs := ParseScutil(fixture(t, "scutil.txt"))
	if len(rs) != 9 {
		t.Fatalf("%d resolvers: %+v", len(rs), rs)
	}
	if rs[0].Domain != "" || len(rs[0].Servers) != 2 || rs[0].Servers[0].String() != "10.15.12.100" || rs[0].Port != 53 {
		t.Fatalf("the default resolver: %+v", rs[0])
	}
	if rs[7].Domain != "home.internal" || rs[7].Port != 54 {
		t.Fatalf("the agent's own resolver: %+v", rs[7])
	}
	if rs[8].Ifc != "en0" || len(rs[8].Servers) != 2 {
		t.Fatalf("the scoped resolver: %+v", rs[8])
	}
	ifcs := ParseIfconfig(fixture(t, "ifconfig.txt"))
	if got := TunnelOf(ifcs, netip.MustParseAddr(fixtureNode)); got != "utun9" {
		t.Fatalf("writ's tunnel %q", got)
	}
	if got := TunnelOf(ifcs, netip.MustParseAddr("192.168.171.32")); got != "utun8" {
		t.Fatalf("the VPN's tunnel %q", got)
	}
}

var testULA = params.ULA{0xfd, 0x51, 0x7a, 0x2e, 0x90, 0xc4}

func TestProposeFromTheOwnersMac(t *testing.T) {
	p := Propose(ParseNetstat(fixture(t, "netstat.txt")), "utun9", ParseScutil(fixture(t, "scutil.txt")), testULA)
	want := []string{"10.0.0.0/8@utun8", "172.24.0.0/14@utun8", "172.28.0.0/18@utun8", "192.168.128.1/32@utun8", "192.168.168.0/22@utun8", "203.0.113.150/31@utun8"}
	if got := prefixStrings(p.Routes); !slices.Equal(got, want) {
		t.Fatalf("routes %v, want %v", got, want)
	}
	if addrList(p.DNS) != "10.15.12.100, 10.15.12.200" || len(p.Dropped) != 0 {
		t.Fatalf("dns %v, dropped %v", p.DNS, p.Dropped)
	}
	if _, _, err := p.Fact(); err != nil {
		t.Fatal(err)
	}
	none := Propose(ParseNetstat(fixture(t, "netstat.txt")), "utun8", ParseScutil(fixture(t, "scutil.txt")), testULA)
	if len(none.Routes) != 0 || len(none.DNS) != 0 {
		t.Fatalf("with the VPN taken for writ's tunnel: %+v", none)
	}
}

const scopedRoutes = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.0.1        UGScg                 en0
0/1                10.1.0.1           UGSc                utun4
10.1/16            10.1.0.1           UGSc                utun4
192.168.0          link#15            UCS                   en0      !
10.1.0.1           10.1.0.2           UH                  utun4
10.1.7.9           10.1.0.1           UGHW3I              utun4      9
100.64/10          link#33            USc                 utun6
128.0/1            10.1.0.1           UGSc                utun4
`

func TestProposeFromAScopedVPNResolver(t *testing.T) {
	p := Propose(ParseNetstat([]byte(scopedRoutes)), "utun6", ParseScutil(fixture(t, "scutil-scoped.txt")), testULA)
	if got := prefixStrings(p.Routes); !slices.Equal(got, []string{"10.1.0.0/16@utun4"}) {
		t.Fatalf("a full tunnel's halves are not left out: %v", got)
	}
	if addrList(p.DNS) != "10.1.0.53, 10.1.0.54, 10.1.0.55, 10.1.0.56" || addrList(p.Dropped) != "192.168.0.1, 8.8.8.8, 10.1.0.57, fd00::53" {
		t.Fatalf("dns %v, dropped %v", p.DNS, p.Dropped)
	}
	split := "Destination Gateway Flags Netif Expire\n10.1/16 10.1.0.1 UGSc utun4\n100.64/10 link#33 USc utun6\n"
	narrow := Propose(ParseNetstat([]byte(split)), "utun6", ParseScutil(fixture(t, "scutil-scoped.txt")), testULA)
	if got := prefixStrings(narrow.Routes); !slices.Equal(got, []string{"10.1.0.0/16@utun4"}) {
		t.Fatalf("routes %v", got)
	}
	if addrList(narrow.DNS) != "10.1.0.53, 10.1.0.54, 10.1.0.55, 10.1.0.56" || !slices.Contains(narrow.Dropped, netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("dns %v, dropped %v", narrow.DNS, narrow.Dropped)
	}
}

func addrList(as []netip.Addr) string {
	if len(as) == 0 {
		return "none"
	}
	parts := make([]string, len(as))
	for i, a := range as {
		parts[i] = a.String()
	}
	return strings.Join(parts, ", ")
}
