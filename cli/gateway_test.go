package cli

import (
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

const fixtureNode = "fd51:7a2e:90c4:a4c0:22f8:7b79:3f60:a86c"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/gateway/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func prefixStrings(rs []vpnRoute) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.Prefix.String() + "@" + r.Ifc
	}
	return out
}

func TestParseNetstat(t *testing.T) {
	rs := parseNetstat(fixture(t, "netstat.txt"))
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
	rs := parseScutil(fixture(t, "scutil.txt"))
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
	ifcs := parseIfconfig(fixture(t, "ifconfig.txt"))
	if got := tunnelOf(ifcs, netip.MustParseAddr(fixtureNode)); got != "utun9" {
		t.Fatalf("writ's tunnel %q", got)
	}
	if got := tunnelOf(ifcs, netip.MustParseAddr("192.168.171.32")); got != "utun8" {
		t.Fatalf("the VPN's tunnel %q", got)
	}
}

var testULA = params.ULA{0xfd, 0x51, 0x7a, 0x2e, 0x90, 0xc4}

func TestProposeFromTheOwnersMac(t *testing.T) {
	p := propose(parseNetstat(fixture(t, "netstat.txt")), "utun9", parseScutil(fixture(t, "scutil.txt")), testULA)
	want := []string{"10.0.0.0/8@utun8", "172.24.0.0/14@utun8", "172.28.0.0/18@utun8", "192.168.128.1/32@utun8", "192.168.168.0/22@utun8", "203.0.113.150/31@utun8"}
	if got := prefixStrings(p.Routes); !slices.Equal(got, want) {
		t.Fatalf("routes %v, want %v", got, want)
	}
	if addrList(p.DNS) != "10.15.12.100, 10.15.12.200" || len(p.Dropped) != 0 {
		t.Fatalf("dns %v, dropped %v", p.DNS, p.Dropped)
	}
	if _, _, err := p.fact(); err != nil {
		t.Fatal(err)
	}
	none := propose(parseNetstat(fixture(t, "netstat.txt")), "utun8", parseScutil(fixture(t, "scutil.txt")), testULA)
	if len(none.Routes) != 0 || len(none.DNS) != 0 {
		t.Fatalf("with the VPN taken for writ's tunnel: %+v", none)
	}
}

const scopedVPN = `DNS configuration

resolver #1
  nameserver[0] : 192.168.0.1
  if_index : 15 (en0)
  order    : 200000

resolver #2
  domain   : corp.example
  nameserver[0] : 10.1.0.53
  nameserver[1] : 8.8.8.8
  nameserver[2] : 10.1.0.54
  nameserver[3] : 10.1.0.55
  nameserver[4] : 10.1.0.56
  nameserver[5] : 10.1.0.57
  nameserver[6] : fd00::53
  if_index : 31 (utun4)
  order    : 100

resolver #3
  domain   : other.example
  nameserver[0] : 10.1.0.99
  if_index : 15 (en0)

resolver #4
  domain   : writ.internal
  nameserver[0] : 10.1.0.98
  if_index : 33 (utun6)
`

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
	p := propose(parseNetstat([]byte(scopedRoutes)), "utun6", parseScutil([]byte(scopedVPN)), testULA)
	if got := prefixStrings(p.Routes); !slices.Equal(got, []string{"10.1.0.0/16@utun4"}) {
		t.Fatalf("a full tunnel's halves are not left out: %v", got)
	}
	if addrList(p.DNS) != "10.1.0.53, 10.1.0.54, 10.1.0.55, 10.1.0.56" || addrList(p.Dropped) != "192.168.0.1, 8.8.8.8, 10.1.0.57, fd00::53" {
		t.Fatalf("dns %v, dropped %v", p.DNS, p.Dropped)
	}
	split := "Destination Gateway Flags Netif Expire\n10.1/16 10.1.0.1 UGSc utun4\n100.64/10 link#33 USc utun6\n"
	narrow := propose(parseNetstat([]byte(split)), "utun6", parseScutil([]byte(scopedVPN)), testULA)
	if got := prefixStrings(narrow.Routes); !slices.Equal(got, []string{"10.1.0.0/16@utun4"}) {
		t.Fatalf("routes %v", got)
	}
	if addrList(narrow.DNS) != "10.1.0.53, 10.1.0.54, 10.1.0.55, 10.1.0.56" || !slices.Contains(narrow.Dropped, netip.MustParseAddr("8.8.8.8")) {
		t.Fatalf("dns %v, dropped %v", narrow.DNS, narrow.Dropped)
	}
}

type fakeSystem struct {
	status []byte
	out    map[string][]byte
	err    error
}

func (f *fakeSystem) Command(name string, _ ...string) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.out[name], nil
}

func (f *fakeSystem) AgentStatus() ([]byte, error) { return f.status, nil }

func TestGatewayPublish(t *testing.T) {
	s := newShell(t, "a", "mac")
	s.grant("root", "", "a", adminCaps, 3, "6d")
	s.block("dev block")
	s.enroll("a", "root:1", "mac", "", "")
	s.block("dev block")
	if _, err := s.exec("gateway publish -as a"); !errors.Is(err, ErrNoSystem) {
		t.Fatalf("without a system: %v", err)
	}
	l := s.ledger()
	st := l.State()
	n := st.Node(s.fact(l, "a:1.0"))
	addr := netip.AddrFrom16(dataplane.Address(st.Params().NetworkPrefix, st.Key(n.Key).Raw()))
	sys := &fakeSystem{status: []byte(`{"ipv6":"` + addr.String() + `","ipv4":"100.64.0.10"}`), out: map[string][]byte{
		"/usr/sbin/netstat": fixture(t, "netstat.txt"),
		"/sbin/ifconfig":    []byte(strings.ReplaceAll(string(fixture(t, "ifconfig.txt")), fixtureNode, addr.String())),
		"/usr/sbin/scutil":  fixture(t, "scutil.txt"),
	}}
	s.e.System = sys
	s.e.In = strings.NewReader("n\n")
	out := s.run("gateway publish -as a")
	if !strings.Contains(out, "writ's tunnel utun9") || !strings.Contains(out, "192.168.168.0/22 via utun8") || !strings.Contains(out, "DNS servers inside them: 10.15.12.100, 10.15.12.200") ||
		!strings.Contains(out, "nothing queued") {
		t.Fatalf("declined:\n%s", out)
	}
	s.e.In = strings.NewReader("y\n")
	out = s.run("gateway publish -as a")
	if !strings.Contains(out, "queued a:2") || !strings.Contains(out, "dns 10.15.12.100,10.15.12.200") || !strings.Contains(out, "era root:1") {
		t.Fatalf("accepted:\n%s", out)
	}
	s.run("sign a:2 -key a")
	s.block("dev block")
	l = s.ledger()
	f := s.fact(l, "a:2.0")
	if !s.inForce(l, "a:2.0") || l.State().RouteDNS(f).Len() != 2 || l.State().Attached(f).Node != s.fact(l, "a:1.0") {
		t.Fatal("the published Route is not in force on the Mac")
	}
	if out := s.run("gateway publish -as a -yes"); !strings.Contains(out, "already in force") {
		t.Fatalf("again:\n%s", out)
	}
	sys.out["/usr/sbin/scutil"] = []byte(scopedVPN)
	out = s.run("gateway publish -as a -yes")
	if !strings.Contains(out, "queued a:3") || !strings.Contains(out, "retract the older Routes on this node: writ op retract -as a -era root:1 -facts a:2.0") {
		t.Fatalf("a changed DNS:\n%s", out)
	}
	sys.status = []byte(`{"ipv6":"fd00::1"}`)
	if _, err := s.exec("gateway publish -as a -yes"); !errors.Is(err, errNoAgent) {
		t.Fatalf("another node: %v", err)
	}
	sys.status = []byte(`{"ipv6":"` + addr.String() + `"}`)
	sys.out["/usr/sbin/netstat"] = []byte("Routing tables\n\nInternet:\nDestination Gateway Flags Netif Expire\ndefault 192.168.0.1 UGScg en0\n")
	if _, err := s.exec("gateway publish -as a -yes"); !errors.Is(err, errNoNetworks) {
		t.Fatalf("no VPN: %v", err)
	}
	_ = state.NoFact
}
