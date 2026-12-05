package cli

import (
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/state"
)

const fixtureNode = "fd51:7a2e:90c4:a4c0:22f8:7b79:3f60:a86c"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("gateway/testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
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
	sys.out["/usr/sbin/scutil"] = append(fixture(t, "scutil.txt"), "\nresolver #9\n  nameserver[0] : 8.8.8.8\n"...)
	s.e.In = strings.NewReader("n\n")
	out = s.run("gateway publish -as a")
	if !strings.Contains(out, "DNS servers left out (outside these networks, not reached through the VPN that offers them, listed through two interfaces, or more than 4): 8.8.8.8\n") {
		t.Fatalf("a server left out:\n%s", out)
	}
	sys.out["/usr/sbin/scutil"] = fixture(t, "scutil.txt")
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
	sys.out["/usr/sbin/scutil"] = fixture(t, "scutil-scoped.txt")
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
