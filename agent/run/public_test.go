package run

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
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

func TestPublicDNSAsksOncePerRefresh(t *testing.T) {
	for _, c := range []struct {
		name    string
		refresh time.Duration
		want    string
	}{
		{"within the refresh", time.Hour, "disabled"},
		{"after the refresh", time.Nanosecond, "not served"},
	} {
		a := &Agent{cfg: config.Config{DNS: config.DNS{Refresh: config.Duration(c.refresh)}}}
		if got := a.publicDNS(); got != "disabled" {
			t.Fatalf("%s: first %q", c.name, got)
		}
		a.names = &dnsd.Server{}
		time.Sleep(time.Millisecond)
		if got := a.publicDNS(); got != c.want {
			t.Fatalf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
