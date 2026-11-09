package peerview

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/dataplane"
)

func TestNewView(t *testing.T) {
	c := &dataplane.Config{IPv6: [16]byte{0: 0xfd, 15: 1}, HasIPv4: true, IPv4: [4]byte{100, 64, 0, 1},
		Peers: []dataplane.Peer{{WireGuard: [32]byte{9}, IPv6: [16]byte{0: 0xfd, 15: 9}}, {WireGuard: [32]byte{2}, IPv6: [16]byte{0: 0xfd, 15: 2}, HasIPv4: true, IPv4: [4]byte{100, 64, 0, 2}}}}
	v := New(c, nil, 3)
	if v.Protocol != 3 || v.Name != "" || v.IPv6 != "fd00::1" || v.IPv4 != "100.64.0.1" || len(v.peers) != 2 {
		t.Fatalf("%+v", v)
	}
	if v.peers[0].wg != [32]byte{2} || v.peers[0].status.IPv4 != "100.64.0.2" || v.peers[1].status.IPv6 != "fd00::9" || v.peers[1].status.IPv4 != "" {
		t.Fatalf("peers %+v", v.peers)
	}
}

func TestNewViewNamesPeers(t *testing.T) {
	var k [32]byte
	for i := range k {
		k[i] = byte(i)
	}
	c := &dataplane.Config{IPv6: [16]byte{0: 0xfd, 15: 1}, Peers: []dataplane.Peer{{WireGuard: k, IPv6: [16]byte{0: 0xfd, 15: 2}}}}
	v := newView(c, []named{{[16]byte{0: 0xfd, 15: 2}, "mac2.me.user.writ.internal"}, {[16]byte{0: 0xfd, 15: 1}, "se.me.user.writ.internal"}}, 1)
	if v.Name != "se.me.user.writ.internal" || v.Named("peer(AAEC…dHh8) - x") != "peer(mac2.me.user.writ.internal) - x" {
		t.Fatalf("%q %q", v.Name, v.Named("peer(AAEC…dHh8) - x"))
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
	v := &View{peers: []Peer{
		{[32]byte{1}, statusd.Peer{Name: "nas.home.internal", IPv6: "fd00::1"}},
		{[32]byte{2}, statusd.Peer{Name: "", IPv6: "fd00::2"}},
		{[32]byte{3}, statusd.Peer{Name: "box.home.internal", IPv6: "fd00::3"}},
	}}
	direct := []tunnel.Stat{
		{WireGuard: [32]byte{1}, Endpoint: "192.0.2.1:51820", Last: at},
		{WireGuard: [32]byte{3}, Endpoint: "relay:abc", Last: at.Add(time.Second)},
		{WireGuard: [32]byte{2}},
		{WireGuard: [32]byte{7}, Endpoint: "relay:x", Last: at},
	}
	never := statusd.Peer{IPv6: "fd00::2", State: statusd.Never}
	box := statusd.Peer{Name: "box.home.internal", IPv6: "fd00::3", Handshake: at.Unix() + 1, Relayed: true}
	nas := statusd.Peer{Name: "nas.home.internal", IPv6: "fd00::1", Handshake: at.Unix()}
	state := func(p statusd.Peer, s string) statusd.Peer { p.State = s; return p }
	for _, c := range []struct {
		name  string
		stats []tunnel.Stat
		now   time.Time
		want  []statusd.Peer
	}{
		{"no statistics", nil, at, []statusd.Peer{
			{IPv6: "fd00::2", State: statusd.Never}, {Name: "box.home.internal", IPv6: "fd00::3", State: statusd.Never}, {Name: "nas.home.internal", IPv6: "fd00::1", State: statusd.Never}}},
		{"online by the most recent handshake, then never", direct, at.Add(10 * time.Second), []statusd.Peer{state(box, statusd.Online), state(nas, statusd.Online), never}},
		{"one online, one past the threshold", direct, at.Add(3 * time.Minute), []statusd.Peer{state(box, statusd.Online), state(nas, statusd.Offline), never}},
		{"both offline", direct, at.Add(time.Hour), []statusd.Peer{state(box, statusd.Offline), state(nas, statusd.Offline), never}},
	} {
		got, _ := json.Marshal(v.Peers(c.stats, c.now, 3*time.Minute))
		want, _ := json.Marshal(c.want)
		if string(got) != string(want) {
			t.Fatalf("%s: %s, want %s", c.name, got, want)
		}
	}
}

func TestNamed(t *testing.T) {
	var k, twin [32]byte
	for i := range k {
		k[i] = byte(i)
	}
	twin = k
	twin[10] ^= 0xff
	other := twin
	other[0] = 0xff
	v := &View{short: abbreviate([]Peer{{k, statusd.Peer{Name: "mac2.me.user.writ.internal"}}, {[32]byte{9}, statusd.Peer{}}})}
	for _, c := range []struct{ in, want string }{
		{"peer(AAEC…dHh8) - Failed to send handshake initiation: no known endpoint for peer", "peer(mac2.me.user.writ.internal) - Failed to send handshake initiation: no known endpoint for peer"},
		{"peer(CQAA…AAAA) - Handshake did not complete", "peer(CQAA…AAAA) - Handshake did not complete"},
		{"peer(ZZZZ…ZZZZ) - unknown", "peer(ZZZZ…ZZZZ) - unknown"},
		{"relay registration failed", "relay registration failed"},
	} {
		if got := v.Named(c.in); got != c.want {
			t.Errorf("%q: %q", c.in, got)
		}
	}
	shared := abbreviate([]Peer{{k, statusd.Peer{Name: "a.home.internal"}}, {twin, statusd.Peer{Name: "b.home.internal"}}, {other, statusd.Peer{Name: "c.home.internal"}}})
	if len(shared) != 1 || shared[0].name != "peer(c.home.internal)" {
		t.Fatalf("two peers with one abbreviation: %+v", shared)
	}
}
