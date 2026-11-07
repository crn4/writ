package run

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/crn4/writ/agent/dnsd"
	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/dataplane"
)

func TestNewView(t *testing.T) {
	c := &dataplane.Config{IPv6: [16]byte{0: 0xfd, 15: 1}, HasIPv4: true, IPv4: [4]byte{100, 64, 0, 1},
		Peers: []dataplane.Peer{{WireGuard: [32]byte{9}, IPv6: [16]byte{0: 0xfd, 15: 9}}, {WireGuard: [32]byte{2}, IPv6: [16]byte{0: 0xfd, 15: 2}, HasIPv4: true, IPv4: [4]byte{100, 64, 0, 2}}}}
	v := newView(c, nil)
	if v.name != "" || v.v6 != "fd00::1" || v.v4 != "100.64.0.1" || len(v.peers) != 2 {
		t.Fatalf("%+v", v)
	}
	if v.peers[0].wg != [32]byte{2} || v.peers[0].peer.IPv4 != "100.64.0.2" || v.peers[1].peer.IPv6 != "fd00::9" || v.peers[1].peer.IPv4 != "" {
		t.Fatalf("peers %+v", v.peers)
	}
}

func TestNameOf(t *testing.T) {
	names := []named{{[16]byte{1}, "a.home.internal"}, {[16]byte{3}, "c.home.internal"}}
	for _, c := range []struct {
		v6   [16]byte
		want string
	}{{[16]byte{1}, "a.home.internal"}, {[16]byte{2}, ""}, {[16]byte{3}, "c.home.internal"}, {[16]byte{4}, ""}} {
		if got := nameOf(names, c.v6); got != c.want {
			t.Fatalf("%x: %q, want %q", c.v6, got, c.want)
		}
	}
}

func TestPeerStatus(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	peers := []viewPeer{
		{[32]byte{1}, statusd.Peer{Name: "nas.home.internal", IPv6: "fd00::1"}},
		{[32]byte{2}, statusd.Peer{Name: "", IPv6: "fd00::2"}},
		{[32]byte{3}, statusd.Peer{Name: "box.home.internal", IPv6: "fd00::3"}},
	}
	for _, c := range []struct {
		name  string
		stats []tunnel.Stat
		want  []statusd.Peer
	}{
		{"no statistics", nil, []statusd.Peer{{IPv6: "fd00::2"}, {Name: "box.home.internal", IPv6: "fd00::3"}, {Name: "nas.home.internal", IPv6: "fd00::1"}}},
		{"direct, relayed, never and unknown", []tunnel.Stat{
			{WireGuard: [32]byte{1}, Endpoint: "192.0.2.1:51820", Last: at},
			{WireGuard: [32]byte{3}, Endpoint: "relay:abc", Last: at.Add(time.Second)},
			{WireGuard: [32]byte{2}},
			{WireGuard: [32]byte{7}, Endpoint: "relay:x", Last: at},
		}, []statusd.Peer{{IPv6: "fd00::2"}, {Name: "box.home.internal", IPv6: "fd00::3", Handshake: at.Unix() + 1, Relayed: true}, {Name: "nas.home.internal", IPv6: "fd00::1", Handshake: at.Unix()}}},
	} {
		got, _ := json.Marshal(peerStatus(peers, c.stats))
		want, _ := json.Marshal(c.want)
		if string(got) != string(want) {
			t.Fatalf("%s: %s, want %s", c.name, got, want)
		}
	}
}

type resolverParent struct {
	integrated bool
	err        error
	calls      int
}

func (p *resolverParent) Address(netip.Addr) error { return nil }
func (p *resolverParent) DNS() ([]*os.File, error) { return nil, nil }
func (p *resolverParent) Resolver() (bool, error)  { p.calls++; return p.integrated, p.err }

func TestDNSStateIsReadNotAsked(t *testing.T) {
	for _, c := range []struct {
		name       string
		names      bool
		served     int32
		integrated bool
		err        error
		before     string
		after      string
		calls      int
	}{
		{"disabled", false, 0, false, nil, "disabled", "disabled", 0},
		{"not served", true, 0, true, nil, "not served", "not served", 0},
		{"integrated", true, 1, true, nil, "served, integration unknown", "integrated", 1},
		{"not integrated", true, 1, false, nil, "served, integration unknown", "not integrated", 1},
		{"the parent does not answer", true, 1, true, errors.New("timeout"), "served, integration unknown", "served, integration unknown", 1},
	} {
		parent := &resolverParent{integrated: c.integrated, err: c.err}
		a := &Agent{plane: plane{parent: parent}}
		if c.names {
			a.names = &dnsd.Server{}
		}
		a.served.Store(c.served)
		for range 3 {
			if got := a.dnsState(); got != c.before {
				t.Fatalf("%s: before the check %q, want %q", c.name, got, c.before)
			}
		}
		a.checkDNS()
		for range 3 {
			if got := a.dnsState(); got != c.after {
				t.Fatalf("%s: after the check %q, want %q", c.name, got, c.after)
			}
		}
		if parent.calls != c.calls {
			t.Fatalf("%s: the parent was asked %d times, want %d", c.name, parent.calls, c.calls)
		}
	}
}
