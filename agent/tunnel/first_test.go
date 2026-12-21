package tunnel

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/device"
)

const deadEndpoint = "127.0.0.1:9"

func keepalive(t *testing.T, n *node, peer [32]byte, want string) {
	t.Helper()
	get, err := n.tun.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	in := false
	for line := range strings.Lines(get) {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "public_key="); ok {
			in = v == hex.EncodeToString(peer[:])
		}
		if v, ok := strings.CutPrefix(line, "persistent_keepalive_interval="); ok && in {
			if v != want {
				t.Fatalf("keepalive %s, want %s", v, want)
			}
			return
		}
	}
	t.Fatalf("no keepalive for the peer, want %s", want)
}

func TestFirstEndpointLeavesAPeerThatReachedFirst(t *testing.T) {
	for _, c := range []struct {
		name   string
		server bool
	}{{"the peer keeps sending", false}, {"only this node sends", true}} {
		t.Run(c.name, func(t *testing.T) {
			e1, e2 := ends{}, ends{}
			cfg := Config{Keepalive: 7, Retry: 100 * time.Millisecond}
			me, n2 := newNodeWith(t, cfg, 1, newFilter(t), e1), newNodeWith(t, cfg, 2, newFilter(t), e2)
			pol := policy{{2, 1, tcp, 22}: true, {1, 2, tcp, 22}: true}
			if err := me.tun.Apply(plan(me, n2), pol); err != nil {
				t.Fatal(err)
			}
			if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
				t.Fatal(err)
			}
			if err := n2.tun.SetEndpoint(&me.pub, e1[me.pub].String()); err != nil {
				t.Fatal(err)
			}
			serve(t, me, 22)
			serve(t, n2, 22)
			if !reaches(t, n2, me, 22) {
				t.Fatal("no session from the peer")
			}
			h := handshake(t, me, n2.pub)
			if h.Endpoint == "" || h.Last.IsZero() {
				t.Fatalf("the peer's endpoint was not learned from its packets: %+v", h)
			}
			me.tun.snapshot = func(dst []Stat) ([]Stat, error) {
				dst = append(dst, Stat{WireGuard: [32]byte{0: 0xff}, Endpoint: deadEndpoint})
				dst, err := me.tun.Stats(dst)
				return append(dst, Stat{WireGuard: [32]byte{}, Endpoint: deadEndpoint}), err
			}
			live := []time.Time{{}}
			if err := me.tun.SetEndpoints([]Endpoint{{WireGuard: n2.pub, Addr: deadEndpoint}}, live); err != nil {
				t.Fatal(err)
			}
			if !live[0].Equal(h.Last) {
				t.Fatalf("a live session is reported as left at %v, want its handshake at %v", live[0], h.Last)
			}
			if now := handshake(t, me, n2.pub); now.Endpoint != h.Endpoint {
				t.Fatalf("the endpoint the peer reached from was overwritten: %s, was %s", now.Endpoint, h.Endpoint)
			}
			keepalive(t, me, n2.pub, "7")
			from, to := n2, me
			if c.server {
				from, to = me, n2
			}
			if !connects(from, to, 22, 700*time.Millisecond) {
				t.Fatal("the session stalled after the first endpoint")
			}
			if now := handshake(t, me, n2.pub); !now.Last.Equal(h.Last) {
				t.Fatalf("a new handshake after the first endpoint: %v, then %v", h.Last, now.Last)
			}
		})
	}
}

func TestLaterEndpointMovesALiveSession(t *testing.T) {
	for _, c := range []struct {
		name            string
		shared, reapply bool
	}{{"an endpoint set on the device", false, false}, {"after the plan was applied again", false, true}, {"an endpoint from the book at install", true, false}} {
		t.Run(c.name, func(t *testing.T) {
			e1, e2 := ends{}, ends{}
			if c.shared {
				e2 = e1
			}
			me, n2 := newNode(t, 1, newFilter(t), e1), newNode(t, 2, newFilter(t), e2)
			pol := policy{{1, 2, tcp, 22}: true}
			if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
				t.Fatal(err)
			}
			if err := me.tun.Apply(plan(me, n2), pol); err != nil {
				t.Fatal(err)
			}
			serve(t, n2, 22)
			if !c.shared {
				if err := me.tun.SetEndpoint(&n2.pub, e2[n2.pub].String()); err != nil {
					t.Fatal(err)
				}
			}
			if !reaches(t, me, n2, 22) {
				t.Fatal("no session")
			}
			if c.reapply {
				if err := me.tun.Apply(plan(me, n2), pol); err != nil {
					t.Fatal(err)
				}
			}
			live := []time.Time{{}}
			if err := me.tun.SetEndpoints([]Endpoint{{WireGuard: n2.pub, Addr: deadEndpoint}}, live); err != nil {
				t.Fatal(err)
			}
			if !live[0].IsZero() {
				t.Fatal("a later endpoint is reported as left")
			}
			if h := handshake(t, me, n2.pub); h.Endpoint != deadEndpoint {
				t.Fatalf("a later endpoint of a live session was not set: %s", h.Endpoint)
			}
		})
	}
}

func TestFirstEndpointsTakeOneSnapshot(t *testing.T) {
	e := ends{}
	me, n2, n3 := newNode(t, 1, newFilter(t), e), newNode(t, 2, newFilter(t), ends{}), newNode(t, 3, newFilter(t), ends{})
	if err := me.tun.Apply(plan(me, n2, n3), policy{}); err != nil {
		t.Fatal(err)
	}
	snapshots := 0
	me.tun.snapshot = func(dst []Stat) ([]Stat, error) {
		snapshots++
		return me.tun.Stats(dst)
	}
	batch := []Endpoint{{WireGuard: n2.pub, Addr: deadEndpoint}, {WireGuard: n3.pub, Addr: deadEndpoint}}
	if err := me.tun.SetEndpoints(batch, make([]time.Time, 2)); err != nil {
		t.Fatal(err)
	}
	if snapshots != 1 {
		t.Fatalf("%d snapshots for a batch of first endpoints", snapshots)
	}
	if err := me.tun.SetEndpoints(batch, make([]time.Time, 2)); err != nil {
		t.Fatal(err)
	}
	if snapshots != 1 {
		t.Fatalf("%d snapshots after a batch without first endpoints", snapshots)
	}
}

func TestFirstEndpointVerdict(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	key := [32]byte{7}
	for _, c := range []struct {
		name    string
		st      Stat
		reached bool
	}{
		{name: "no packet from the peer", st: Stat{Rx: 0}},
		{name: "a live session", st: Stat{Endpoint: "198.51.100.15:33408", Last: now.Add(-time.Second), Rx: 180}, reached: true},
		{name: "a session at the end of its window", st: Stat{Endpoint: "198.51.100.15:33408", Last: now.Add(-device.RejectAfterTime + time.Second), Rx: 180}, reached: true},
		{name: "a session past its window", st: Stat{Endpoint: "198.51.100.15:33408", Last: now.Add(-device.RejectAfterTime), Rx: 180}},
		{name: "a handshake from the future", st: Stat{Endpoint: "198.51.100.15:33408", Last: now.Add(time.Minute), Rx: 180}},
		{name: "a handshake under way", st: Stat{Endpoint: "198.51.100.15:33408", Rx: 148}},
		{name: "an endpoint without a packet", st: Stat{Endpoint: "198.51.100.15:33408"}},
	} {
		c.st.WireGuard = key
		tn := &Tunnel{fstats: []Stat{{WireGuard: [32]byte{1}, Endpoint: "203.0.113.1:1", Last: now}, c.st, {WireGuard: [32]byte{9}, Endpoint: "203.0.113.9:1", Last: now}}}
		last := tn.reached(&key, now)
		if reached := !last.IsZero(); reached != c.reached || reached && !last.Equal(c.st.Last) {
			t.Fatalf("%s: reached %v at %v, want %v at %v", c.name, reached, last, c.reached, c.st.Last)
		}
	}
}
