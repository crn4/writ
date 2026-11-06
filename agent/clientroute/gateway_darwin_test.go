package clientroute

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func ifv4(ps ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ps))
	for i, p := range ps {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

func TestGatewayInterfaces(t *testing.T) {
	host := []hostInterface{
		{Name: "lo0", Loopback: true, V4: ifv4("127.0.0.1/8")},
		{Name: "en0", Broadcast: true, V4: ifv4("192.168.0.36/24")},
		{Name: "en1"},
		{Name: "utun8", V4: ifv4("192.168.171.32/22")},
		{Name: "utun9", V4: ifv4("100.64.0.9/10")},
		{Name: "bridge0"},
		{Name: "bridge100", Broadcast: true, V4: ifv4("192.168.64.1/24")},
		{Name: "bridge101", Broadcast: true, V4: ifv4("192.168.65.1/24")},
		{Name: "vmenet0"},
		{Name: "en0 x", V4: ifv4("10.9.9.9/24")},
		{Name: "en5", Broadcast: true, V4: ifv4("10.1.2.3/32", "10.1.3.1/31")},
	}
	virtual := func(name string) bool { return name == "bridge100" }
	for _, c := range []struct {
		name            string
		tun             string
		linked          bool
		egress, isolate []string
		virtual         []string
		broadcasts      []string
	}{
		{"linked", "utun9", true,
			[]string{"en0", "utun8", "bridge100", "bridge101", "en5"},
			[]string{"en0", "en1", "utun8", "bridge0", "bridge101", "en5"},
			[]string{"bridge100", "vmenet0"},
			[]string{"192.168.0.255", "192.168.64.255", "192.168.65.255"}},
		{"before the tunnel is linked", "", false,
			nil,
			[]string{"en0", "en1", "utun8", "utun9", "bridge0", "bridge101", "en5"},
			[]string{"bridge100", "vmenet0"},
			[]string{"192.168.0.255", "192.168.64.255", "192.168.65.255"}},
	} {
		g := forwarding(host, c.tun, c.linked, virtual)
		var bc []string
		for _, a := range g.Broadcasts {
			bc = append(bc, a.String())
		}
		if g.Forward != c.linked || !slices.Equal(g.Egress, c.egress) || !slices.Equal(g.Isolate, c.isolate) || !slices.Equal(g.Virtual, c.virtual) || !slices.Equal(bc, c.broadcasts) {
			t.Errorf("%s: forward %v egress %v isolate %v virtual %v broadcasts %v", c.name, g.Forward, g.Egress, g.Isolate, g.Virtual, bc)
		}
	}
}

func TestVirtualBridgeKind(t *testing.T) {
	vm := "bridge100: flags=8a63<UP>\n\tmember: vmenet0 flags=3<LEARNING,DISCOVER>\n"
	tb := "bridge0: flags=8863<UP>\n\tmember: en1 flags=3<LEARNING,DISCOVER>\n\tmember: en2 flags=3<LEARNING,DISCOVER>\n"
	mixed := vm + "\tmember: en3 flags=3<LEARNING,DISCOVER>\n"
	empty := "bridge1: flags=8863<UP>\n"
	shown := map[string]string{"bridge100": vm, "bridge0": tb, "bridge102": mixed, "bridge1": empty, "en0": vm}
	virtual := func(name string) bool { return VirtualMembers(shown[name]) }
	for _, c := range []struct {
		name string
		want bool
	}{{"bridge100", true}, {"bridge0", false}, {"bridge102", false}, {"bridge1", false}, {"en0", false}} {
		if got := virtualBridge(c.name, virtual); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestPfName(t *testing.T) {
	for _, c := range []struct {
		name string
		want bool
	}{{"en0", true}, {"bridge100", true}, {"XHC20", true}, {"", false}, {"en0 x", false}, {"en0}", false}, {"a234567890123456", false}, {"utun-1", false}} {
		if got := pfName(c.name); got != c.want {
			t.Errorf("%q: %v", c.name, got)
		}
	}
}

func TestPfRulesGateway(t *testing.T) {
	c := &Config{UID: 501, Interface: "utun", DNSPort: 53}
	if r, _ := pfRules(c, &Want{}); r.Gateway != nil {
		t.Fatal("gateway rules on a node that is not a gateway")
	}
	c.Gateway = true
	if r, _ := pfRules(c, &Want{}); r.Gateway == nil || r.Gateway.Forward || r.Gateway.Egress != nil {
		t.Fatalf("a gateway that forwards before its tunnel is linked: %+v", r.Gateway)
	}
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	if r, _ := pfRules(c, &Want{Link: uint32(lo.Index)}); r.Gateway == nil || !r.Gateway.Forward || r.Tun != "lo0" || slices.Contains(r.Gateway.Isolate, "lo0") {
		t.Fatalf("linked gateway %+v", r.Gateway)
	}
}

func TestPfRulesUnreadableInterfaces(t *testing.T) {
	defer func(f func() ([]hostInterface, error)) { interfaces = f }(interfaces)
	interfaces = func() ([]hostInterface, error) { return nil, errors.New("no interfaces") }
	c := &Config{UID: 501, Interface: "utun", DNSPort: 53}
	if _, err := pfRules(c, &Want{}); err != nil {
		t.Fatalf("a node that is not a gateway needs no interfaces: %v", err)
	}
	c.Gateway = true
	if r, err := pfRules(c, &Want{}); err == nil || r != nil {
		t.Fatal("a gateway anchor without the interfaces to isolate")
	}
	if err := Apply(c, &Want{}); err == nil {
		t.Fatal("applied without the interfaces to isolate")
	}
}
