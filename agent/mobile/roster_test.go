package mobile

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"github.com/crn4/writ/agent/chain"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/reflex"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/roster/rostertest"
	"golang.zx2c4.com/wireguard/conn"
)

func swapCore(t *testing.T, rc *rostertest.Chain, n *bundle.Network) *Core {
	t.Helper()
	c := &Core{net: n, dir: t.TempDir(), l: rc.Ledger(t, t.TempDir()), set: DefaultSettings(), log: slog.New(slog.DiscardHandler), applied: &sync.Mutex{}, ends: &endpoints{},
		kick: make(chan struct{}, 1), ctx: context.Background()}
	c.entry, c.relayPort = bootOf(n), relayPortOf(n, 0)
	live, sources, _, asked, err := chain.NewLive(c.liveConfig())
	if err != nil {
		t.Fatal(err)
	}
	c.Live = live
	r := c.Roster()
	relays := r.Relays()
	c.relayList.Store(&relays)
	if c.Pinned, err = follow.NewPinned(c.l, follow.Trust{Height: 1}, sources, time.Now, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	c.server = reach.New(c.serverConfig(r))
	c.SetOnRoster(c.rosterChanged)
	if c.Gate, err = gate.New(gate.Config{ChainID: c.l.State().ChainID(), Rule: c.set.Freshness.Rule(c.set.TrustPeriod), Drift: time.Minute, Timeout: time.Second, SavePath: filepath.Join(t.TempDir(), freshFile)},
		asked, c.Check, c.Sets, clock.System{}, time.Now); err != nil {
		t.Fatal(err)
	}
	c.inst = &installer{ends: c.ends, bind: reflex.NewBind(conn.NewStdNetBind(), 1500), installed: &c.installed, routed: []gatewayPeer{{node: op.KeyID{7}}}}
	c.installed.Store(true)
	c.inst.target(c.relay())
	return c
}

func TestPhoneFollowsTheAnchorSet(t *testing.T) {
	r1 := netip.MustParseAddrPort("198.51.100.1:26662")
	b, cc := netip.MustParseAddrPort("203.0.113.2:443"), netip.MustParseAddrPort("203.0.113.3:443")
	rb, rcc := netip.MustParseAddrPort("203.0.113.2:26662"), netip.MustParseAddrPort("203.0.113.3:26662")
	rc := rostertest.New(t, "a")
	c := swapCore(t, rc, &bundle.Network{Anchors: []bundle.Entry{{URL: "https://198.51.100.1:26660", Relay: r1}}})
	node := op.KeyID{7}
	steps := []struct {
		name   string
		change func()
		urls   []string
		relays []netip.AddrPort
		via    netip.AddrPort
	}{
		{"the packaged anchor", func() {}, []string{"https://198.51.100.1:26660"}, []netip.AddrPort{r1}, r1},
		{"an anchor added: the relay in use stays", func() {
			rc.Upgrade(t, c.l)
			rc.Change(t, c.l, nil, rostertest.Added{Name: "b", At: b})
		}, []string{"https://198.51.100.1:26660", "https://203.0.113.2:443"}, []netip.AddrPort{r1, rb}, r1},
		{"another anchor added after a switch to the second relay", func() {
			c.nextRelay()
			rc.Change(t, c.l, nil, rostertest.Added{Name: "c", At: cc})
		}, []string{"https://198.51.100.1:26660", "https://203.0.113.2:443", "https://203.0.113.3:443"}, []netip.AddrPort{r1, rb, rcc}, rb},
		{"the packaged anchor removed: its relay goes, the one in use stays", func() {
			rc.Pass(t, c.l, 31*params.Day)
			rc.Change(t, c.l, []string{"a"})
		}, []string{"https://203.0.113.2:443", "https://203.0.113.3:443"}, []netip.AddrPort{rb, rcc}, rb},
		{"the anchor of the relay in use removed: the first relay", func() {
			rc.Pass(t, c.l, 31*params.Day)
			rc.Change(t, c.l, []string{"b"})
		}, []string{"https://203.0.113.3:443"}, []netip.AddrPort{rcc}, rcc},
	}
	for _, s := range steps {
		s.change()
		c.settle()
		var names []string
		for _, tr := range c.Gate.Tries(nil) {
			names = append(names, tr.Name)
		}
		if !slices.Equal(names, s.urls) || !slices.Equal(c.Roster().URLs(), s.urls) {
			t.Fatalf("%s: the gate asks %v", s.name, names)
		}
		if !slices.Equal(c.relayAddrs(), s.relays) || c.relay() != s.via {
			t.Fatalf("%s: relays %v, in use %v", s.name, c.relayAddrs(), c.relay())
		}
		r := c.Roster()
		if _, _, asked, err := c.Links(r); err != nil || len(asked) != len(r.Entries) || slices.ContainsFunc(asked, func(e gate.Entry) bool {
			i := slices.IndexFunc(r.Entries, func(x roster.Entry) bool { return x.URL == e.Name })
			return i < 0 || r.Entries[i].Anchor != e.Anchor
		}) {
			t.Fatalf("%s: the gate's entries do not carry the anchors of the list: %v", s.name, err)
		}
		if gws := c.ends.relayed(); len(gws) != 1 || gws[0].target != relay.Target(s.via, &node) {
			t.Fatalf("%s: gateways %+v", s.name, gws)
		}
	}
}

func TestPhoneTakesTheRelayPort(t *testing.T) {
	entries := func(relays ...string) *bundle.Network {
		n := &bundle.Network{}
		for i, r := range relays {
			e := bundle.Entry{URL: "https://198.51.100." + string(rune('1'+i)) + ":26660"}
			if r != "" {
				e.Relay = netip.MustParseAddrPort(r)
			}
			n.Anchors = append(n.Anchors, e)
		}
		return n
	}
	for _, c := range []struct {
		name string
		n    *bundle.Network
		want uint16
	}{
		{"one port in the package", entries("198.51.100.1:26662", "", "198.51.100.3:26662"), 26662},
		{"no relay in the package: the settings", entries(""), 8443},
	} {
		if got := relayPortOf(c.n, 8443); got != c.want {
			t.Fatalf("%s: %d", c.name, got)
		}
	}
}

func TestPhonePinsOnlyUntilTrusted(t *testing.T) {
	rc := rostertest.New(t, "a")
	c := swapCore(t, rc, &bundle.Network{Anchors: []bundle.Entry{{URL: "https://198.51.100.1:26660"}}})
	next := rostertest.Key(t, "pinned")
	pins, err := anchortls.Pinned([]genesis.Key{genesis.KeyOf(rostertest.Pub(&next))})
	if err != nil {
		t.Fatal(err)
	}
	c.Settings.Pins = pins
	pinned := func() bool {
		k, _ := c.Keys()
		return len(k) == 2 && k[1].ID == rostertest.Pub(&next).ID()
	}
	rc.Pass(t, c.l, 1)
	c.settle()
	if !pinned() {
		t.Fatal("pending: the pinned key is not taken")
	}
	if c.Pinned, err = follow.NewPinned(c.l, follow.Trust{Height: int64(c.l.Height())}, []follow.Through{&follow.HTTPBlocks{}}, time.Now, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	c.settle()
	if pinned() {
		t.Fatal("trusted: the pinned key is still taken")
	}
}

type recorder struct {
	mu    sync.Mutex
	hosts []string
}

func (r *recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hosts = append(r.hosts, req.URL.Host)
	return nil, errors.New("down")
}

func (r *recorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.hosts
	r.hosts = nil
	return out
}

func TestPhoneAsksTheAnchorsOfTheState(t *testing.T) {
	rc := rostertest.New(t, "a")
	c := swapCore(t, rc, &bundle.Network{Anchors: []bundle.Entry{{URL: "https://198.51.100.1:26660", Relay: netip.MustParseAddrPort("198.51.100.1:26662")}}})
	rec := &recorder{}
	c.HTTP.Transport = rec
	k := rostertest.Key(t, "phone")
	c.signer, c.node = &k, rostertest.Pub(&k)
	c.server = reach.New(c.serverConfig(c.Roster()))
	snap := reach.Snapshot{Self: c.node, Height: 5, Hash: [32]byte{5}, Peers: []reach.Peer{{ID: op.KeyID{9}}}}
	asked := func() (blocks, servers []string) {
		rec.take()
		c.Pinned.Climb(context.Background(), int64(c.l.Height())+10)
		blocks = rec.take()
		c.server.Round(context.Background(), &snap, &reach.Local{})
		return blocks, rec.take()
	}
	added := "203.0.113.2:443"
	rc.Upgrade(t, c.l)
	rc.Change(t, c.l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort(added)})
	old, _, _, err := c.Links(c.Roster())
	if err != nil {
		t.Fatal(err)
	}
	if c.Pinned, err = follow.NewPinned(c.l, follow.Trust{Height: int64(c.l.Height())}, old, time.Now, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	c.settle()
	blocks, servers := asked()
	if !slices.Contains(blocks, added) || !slices.Contains(servers, added) {
		t.Fatalf("after an anchor was added: blocks asked of %q, the server's address of %q", blocks, servers)
	}
	c.installed.Store(false)
	c.ends.gateways.Store(nil)
	rc.Change(t, c.l, nil, rostertest.Added{Name: "c", At: netip.MustParseAddrPort("203.0.113.3:443")})
	c.settle()
	if len(c.relayAddrs()) != 3 || c.ends.relayed() != nil {
		t.Fatalf("a relay change while not installed set gateways: %v %+v", c.relayAddrs(), c.ends.relayed())
	}
}

func TestPhoneSettleReportsAFailedRebuild(t *testing.T) {
	rc := rostertest.New(t, "a")
	c := swapCore(t, rc, &bundle.Network{Anchors: []bundle.Entry{{URL: "https://198.51.100.1:26660"}}})
	if err := c.settle(); err != nil {
		t.Fatal(err)
	}
	before := c.Roster()
	rc.Upgrade(t, c.l)
	rc.Change(t, c.l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
	answer := c.Settings.MaxAnswer
	c.Settings.MaxAnswer = 0
	if err := c.settle(); err == nil || c.Roster() != before {
		t.Fatalf("a rebuild that cannot reach the new anchors: %v", err)
	}
	var err error
	if c.Pinned, err = follow.NewPinned(c.l, follow.Trust{Height: int64(c.l.Height())}, []follow.Through{&follow.HTTPBlocks{}}, time.Now, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := c.settle(); err == nil || c.root.trust.Height != int64(c.l.Height()) || c.head.Load() == nil {
		t.Fatalf("a trusted head is not kept while the anchors cannot be rebuilt: %v, root %d of %d", err, c.root.trust.Height, c.l.Height())
	}
	c.Settings.MaxAnswer = answer
	if err := c.settle(); err != nil || c.Roster() == before {
		t.Fatalf("the change is not taken after the failure: %v", err)
	}
}

func TestPhoneSettleClosesIdleConnectionsOnceTimed(t *testing.T) {
	rc := rostertest.New(t, "a")
	c := swapCore(t, rc, &bundle.Network{Anchors: []bundle.Entry{{URL: "https://198.51.100.1:26660"}}})
	boot, err := clock.System{}.Boot()
	if err != nil {
		t.Fatal(err)
	}
	save := filepath.Join(t.TempDir(), freshFile)
	now := uint64(time.Now().Unix())
	st := fresh.RuleState{Boot: boot, Grant: fresh.Grant{OK: true, Height: 1, Time: now, Base: fresh.Base{OK: true, Boot: boot}}}
	if err := os.WriteFile(save, st.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, asked, err := c.Links(c.Roster())
	if err != nil {
		t.Fatal(err)
	}
	if c.Gate, err = gate.New(gate.Config{ChainID: c.l.State().ChainID(), Rule: c.set.Freshness.Rule(c.set.TrustPeriod), Drift: time.Minute, Timeout: time.Second, SavePath: save},
		asked, c.Check, c.Sets, clock.System{}, time.Now); err != nil {
		t.Fatal(err)
	}
	if !c.Gate.Timed() {
		t.Fatal("a saved grant of this boot does not give the time")
	}
	idle := &idleCounter{}
	c.HTTP.Transport = idle
	c.settle()
	c.settle()
	if idle.closed != 1 {
		t.Fatalf("idle connections closed %d times on one step to a known time", idle.closed)
	}
}

func gatedCore(t *testing.T, at time.Time) *Core {
	t.Helper()
	rc := rostertest.New(t, "a")
	n := &bundle.Network{Anchors: []bundle.Entry{{URL: "https://198.51.100.1:26660"}}}
	n.Genesis.ChainID = "writ-test"
	c := swapCore(t, rc, n)
	boot, err := clock.System{}.Boot()
	if err != nil {
		t.Fatal(err)
	}
	secs, err := clock.System{}.Seconds()
	if err != nil {
		t.Fatal(err)
	}
	save := filepath.Join(t.TempDir(), freshFile)
	st := fresh.RuleState{Boot: boot, Grant: fresh.Grant{OK: true, Height: 1, Time: uint64(time.Now().Unix()), Base: fresh.Base{OK: true, Boot: boot, Clock: secs, Offset: at.Unix() - int64(secs)}}}
	if err := os.WriteFile(save, st.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, asked, err := c.Links(c.Roster())
	if err != nil {
		t.Fatal(err)
	}
	if c.Gate, err = gate.New(gate.Config{ChainID: c.l.State().ChainID(), Rule: c.set.Freshness.Rule(c.set.TrustPeriod), Drift: time.Minute, Timeout: time.Second, SavePath: save},
		asked, c.Check, c.Sets, clock.System{}, time.Now); err != nil {
		t.Fatal(err)
	}
	if !c.Gate.Timed() {
		t.Fatal("a saved grant of this boot does not give the time")
	}
	return c
}

func phoneAnchor(t *testing.T, c *Core, notAfter time.Time) string {
	t.Helper()
	k := rostertest.Key(t, "tls anchor")
	cert, err := anchortls.New(&k, rostertest.Pub(&k).ID(), c.net.ChainID(), notAfter.Add(-2*time.Hour), notAfter, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	set := []fresh.Anchor{{ID: rostertest.Pub(&k).ID(), Key: k.Public()}}
	c.Settings.Pins = set
	if err := c.Publish(false); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestPhoneChecksAnchorsOnTheGatesTime(t *testing.T) {
	c := gatedCore(t, time.Now().Add(-3*time.Hour))
	url := phoneAnchor(t, c, time.Now().Add(-time.Minute))
	client := c.HTTP
	defer client.CloseIdleConnections()
	res, err := client.Get(url)
	if err != nil {
		t.Fatalf("a binding expired by the wall clock but not by the gate's time is refused: %v", err)
	}
	res.Body.Close()
	c = gatedCore(t, time.Now().Add(2*time.Hour))
	url = phoneAnchor(t, c, time.Now().Add(time.Hour))
	client = c.HTTP
	defer client.CloseIdleConnections()
	if _, err := client.Get(url); !errors.Is(err, anchortls.ErrExpired) {
		t.Fatalf("a binding expired by the gate's time: %v", err)
	}
}
