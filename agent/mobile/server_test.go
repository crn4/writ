package mobile

import (
	"crypto/rand"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/agent/chain"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/sig"
)

func TestSetServerOnlyForTheServer(t *testing.T) {
	pkg := netip.MustParseAddrPort("192.0.2.1:51820")
	c := &Core{applied: &sync.Mutex{}, ends: &endpoints{}, log: slog.New(slog.DiscardHandler), net: &bundle.Network{Endpoint: pkg}}
	c.ends.at.Store(&serverAt{at: pkg.String()})
	server, other := [32]byte{1}, [32]byte{2}
	c.ends.key.Store(&server)
	if err := c.setServer(&other, "203.0.113.9:51820"); err != nil {
		t.Fatal(err)
	}
	if s := c.ends.at.Load(); s.at != "203.0.113.9:51820" || !s.anchor {
		t.Fatalf("server endpoint %+v", s)
	}
	if err := c.setServer(&server, "203.0.113.9:51820"); err != nil {
		t.Fatal(err)
	}
	if err := c.setServer(&other, pkg.String()); err != nil {
		t.Fatal(err)
	}
	if s := c.ends.at.Load(); s.at != pkg.String() || s.anchor {
		t.Fatalf("the package's address shown as the anchor's: %+v", s)
	}
}

func TestLookups(t *testing.T) {
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	l := lookups{every: 10 * time.Minute, retry: time.Second}
	step := func(after time.Duration, silent, again bool, ok bool) bool {
		t.Helper()
		at = at.Add(after)
		if !l.due(at, silent, again) {
			return false
		}
		l.done(at, ok, silent)
		return true
	}
	if !step(0, false, false, true) {
		t.Fatal("no first lookup")
	}
	if step(time.Minute, false, false, true) {
		t.Fatal("a lookup before the interval")
	}
	if !step(9*time.Minute, false, false, true) {
		t.Fatal("no lookup after the interval")
	}
	waits := []time.Duration{}
	for range 12 {
		for d := time.Duration(0); ; d += time.Second {
			if step(time.Second, true, false, true) {
				waits = append(waits, d+time.Second)
				break
			}
		}
	}
	if waits[0] != time.Second || waits[1] != time.Second || waits[2] != 2*time.Second || waits[3] != 4*time.Second || waits[11] != 10*time.Minute {
		t.Fatalf("waits while silent %v", waits)
	}
	if !step(time.Second, true, true, true) {
		t.Fatal("a wake waits for the backoff")
	}
	if step(time.Second, false, false, true) {
		t.Fatal("a lookup right after a healthy one")
	}
	if !step(time.Second, false, true, true) {
		t.Fatal("a path change waits")
	}
	if !step(time.Second, false, true, false) {
		t.Fatal("a second path change waits")
	}
	if step(500*time.Millisecond, false, false, true) || !step(600*time.Millisecond, false, false, true) {
		t.Fatal("a failed lookup is not retried after round_retry")
	}
	for range 12 {
		at = at.Add(10 * time.Minute)
		l.due(at, true, false)
		l.done(at, true, true)
	}
	if !step(time.Second, false, true, false) {
		t.Fatal("a wake waits for a long backoff")
	}
	if step(500*time.Millisecond, false, false, true) || !step(600*time.Millisecond, false, false, true) {
		t.Fatal("a failed lookup after a wake keeps the backoff from before")
	}
}

func TestServerSilent(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	session := 200 * time.Second
	for _, tc := range []struct {
		name string
		st   tunnel.Stat
		tx   uint64
		want bool
	}{
		{"idle without a handshake", tunnel.Stat{Tx: 148}, 148, false},
		{"sending without a handshake", tunnel.Stat{Tx: 296}, 148, true},
		{"sending after an old handshake", tunnel.Stat{Tx: 296, Last: now.Add(-session)}, 148, true},
		{"sending with a recent handshake", tunnel.Stat{Tx: 296, Last: now.Add(-time.Second)}, 148, false},
		{"idle after an old handshake", tunnel.Stat{Tx: 148, Last: now.Add(-time.Hour)}, 148, false},
		{"a re-created peer", tunnel.Stat{Tx: 0}, 148, false},
	} {
		if got := serverSilent(&tc.st, tc.tx, now, session); got != tc.want {
			t.Fatalf("%s: silent %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestServerPolicyAndKnownAddress(t *testing.T) {
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk := k.Public()
	srv, err := op.NewPubKey(pk.Alg(), pk.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	pkg := netip.MustParseAddrPort("192.168.1.10:51820")
	c := &Core{Live: &chain.Live{}, net: &bundle.Network{Endpoint: pkg, Server: srv}, ends: &endpoints{}, set: DefaultSettings()}
	cfg := c.serverConfig(&roster.Roster{})
	if p := cfg.Policy; !p.Public || p.Usable(netip.MustParseAddrPort("10.0.0.1:51820")) {
		t.Fatalf("the phone's policy takes private addresses: %+v", p)
	}
	if cfg.Hold != 10*time.Minute || cfg.Switch != 10*time.Second || cfg.Session != 200*time.Second || cfg.MaxTargets != 1 || cfg.Routable == nil || len(cfg.Relays) != 0 {
		t.Fatalf("server worker config %+v", cfg)
	}
	if _, ok := c.serverSnapshot(); ok {
		t.Fatal("a snapshot before a plan")
	}
	key := [32]byte{9}
	c.ends.key.Store(&key)
	c.head.Store(&follow.Trust{Height: 5, Hash: [32]byte{5}})
	c.installed.Store(true)
	snap, ok := c.serverSnapshot()
	if !ok || len(snap.Peers) != 1 || snap.Peers[0].Known != pkg || snap.Peers[0].WireGuard != key || snap.Peers[0].ID != srv.ID() || snap.Height != 5 {
		t.Fatalf("snapshot %+v", snap)
	}
}
