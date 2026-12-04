package chain

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/roster/rostertest"
)

const bootURL = "https://198.51.100.1:26660"

func rosterChain(t *testing.T, l *ledger.Ledger, root follow.Trust, pins []genesis.Key) *Chain {
	t.Helper()
	d := config.Default()
	pinned, err := anchortls.Pinned(pins)
	if err != nil {
		t.Fatal(err)
	}
	live, sources, tips, endpoints, err := NewLive(LiveConfig{ChainID: l.State().ChainID(), Ledger: l, Pins: pinned, Boot: bootFrom([]config.Anchor{{URL: bootURL, Reflect: "198.51.100.1:26660"}}),
		RelayPort: 26662, FreshTimeout: time.Second, Blocks: time.Duration(d.Light.Timeout), MaxAnswer: d.Light.MaxAnswer, MaxStatus: d.Light.MaxStatus, Check: time.Duration(d.Light.Timeout),
		Source: "configuration", Ctx: context.Background(), Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	c := &Chain{Live: live, ChainID: l.State().ChainID(), log: slog.New(slog.DiscardHandler), headPath: filepath.Join(t.TempDir(), headFile)}
	if c.Pinned, err = follow.NewPinned(l, root, sources, time.Now, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := c.Pinned.SetSources(sources, tips); err != nil {
		t.Fatal(err)
	}
	if c.Gate, err = gate.New(gate.Config{ChainID: c.ChainID, Rule: d.Freshness.Rule(d.Light.TrustPeriod), Timeout: time.Second, Drift: time.Minute, SavePath: filepath.Join(t.TempDir(), freshFile)},
		endpoints, nil, c.Sets, clock.System{}, time.Now); err != nil {
		t.Fatal(err)
	}
	return c
}

func tryNames(g *gate.Gate) []string {
	var out []string
	for _, t := range g.Tries(nil) {
		out = append(out, t.Name)
	}
	return out
}

func TestRosterFollowsTheState(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	c := rosterChain(t, l, follow.Trust{Height: 1}, nil)
	var seen []*roster.Roster
	c.SetOnRoster(func(r *roster.Roster) { seen = append(seen, r) })
	rc.Upgrade(t, l)
	b, cc := netip.MustParseAddrPort("203.0.113.2:443"), netip.MustParseAddrPort("203.0.113.3:443")
	steps := []struct {
		name    string
		change  func()
		urls    []string
		relays  []netip.AddrPort
		ignored int
	}{
		{"the genesis anchor from the configuration", func() {}, []string{bootURL}, nil, 0},
		{"an added anchor beside it", func() { rc.Change(t, l, nil, rostertest.Added{Name: "b", At: b}) },
			[]string{bootURL, "https://203.0.113.2:443"}, []netip.AddrPort{netip.MustParseAddrPort("203.0.113.2:26662")}, 0},
		{"another one", func() { rc.Change(t, l, nil, rostertest.Added{Name: "c", At: cc}) },
			[]string{bootURL, "https://203.0.113.2:443", "https://203.0.113.3:443"}, []netip.AddrPort{netip.MustParseAddrPort("203.0.113.2:26662"), netip.MustParseAddrPort("203.0.113.3:26662")}, 0},
		{"the genesis anchor removed once the others are mature", func() {
			rc.Pass(t, l, 31*params.Day)
			rc.Change(t, l, []string{"a"})
		}, []string{"https://203.0.113.2:443", "https://203.0.113.3:443"}, []netip.AddrPort{netip.MustParseAddrPort("203.0.113.2:26662"), netip.MustParseAddrPort("203.0.113.3:26662")}, 1},
	}
	for i, s := range steps {
		s.change()
		if err := c.settle(); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		r := c.Roster()
		if !slices.Equal(r.URLs(), s.urls) || !slices.Equal(r.Relays(), s.relays) || r.Ignored != s.ignored {
			t.Fatalf("%s: roster %+v", s.name, r)
		}
		if got := tryNames(c.Gate); !slices.Equal(got, s.urls) {
			t.Fatalf("%s: the gate asks %v", s.name, got)
		}
		if got := len(c.Pinned.Tips()); got != len(s.urls) {
			t.Fatalf("%s: %d tips", s.name, got)
		}
		if _, _, endpoints, err := c.Links(r); err != nil || !entriesMatch(endpoints, r) {
			t.Fatalf("%s: the gate's entries do not carry the anchors of the list: %v", s.name, err)
		}
		if i > 0 && (len(seen) != i || seen[i-1] != r) {
			t.Fatalf("%s: %d roster changes reported", s.name, len(seen))
		}
	}
	for _, e := range c.Roster().Entries {
		if e.Anchor == ([32]byte{}) {
			t.Fatalf("an entry of the state without its anchor %+v", e)
		}
	}
	if err := c.settle(); err != nil || len(seen) != 3 {
		t.Fatalf("an unchanged state reported a change: %d %v", len(seen), err)
	}
}

func entriesMatch(es []gate.Entry, r *roster.Roster) bool {
	if len(es) != len(r.Entries) {
		return false
	}
	for i := range es {
		if es[i].Name != r.Entries[i].URL || es[i].Anchor != r.Entries[i].Anchor {
			return false
		}
	}
	return true
}

func TestPinsOnlyUntilTrusted(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	next := rostertest.Key(t, "pinned")
	c := rosterChain(t, l, follow.Trust{Height: 2}, []genesis.Key{genesis.KeyOf(rostertest.Pub(&next))})
	pinned := func() bool {
		k, err := c.Keys()
		if err != nil {
			t.Fatal(err)
		}
		return len(k) == 2 && k[1].ID == rostertest.Pub(&next).ID()
	}
	if err := c.settle(); err != nil || !pinned() {
		t.Fatalf("pending: the pinned key is not taken: %v", err)
	}
	rc.Pass(t, l, 1)
	if err := c.settle(); err != nil || !pinned() {
		t.Fatalf("below the trusted block: the pinned key is not taken: %v", err)
	}
	rc.Pass(t, l, 1)
	c.Pinned = mustTrusted(t, l)
	if err := c.settle(); err != nil || pinned() {
		t.Fatalf("trusted: the pinned key is still taken: %v", err)
	}
}

func mustTrusted(t *testing.T, l *ledger.Ledger) *follow.Pinned {
	t.Helper()
	p, err := follow.NewPinned(l, follow.Trust{Height: int64(l.Height())}, []follow.Through{down{}}, time.Now, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := p.Standing(); st != follow.Trusted {
		t.Fatal("a ledger at the trusted block is not trusted")
	}
	return p
}

func TestBootFrom(t *testing.T) {
	got := bootFrom([]config.Anchor{
		{URL: "https://198.51.100.1:26660", Reflect: "198.51.100.1:26660", Relay: "198.51.100.1:26662"},
		{URL: "https://198.51.100.2:26660"},
	})
	want := []roster.Boot{
		{URL: "https://198.51.100.1:26660", Reflect: netip.MustParseAddrPort("198.51.100.1:26660"), Relay: netip.MustParseAddrPort("198.51.100.1:26662")},
		{URL: "https://198.51.100.2:26660"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
}

func TestSettleKeepsTheHeadWhenTheAnchorsCannotBeRebuilt(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	c := rosterChain(t, l, follow.Trust{Height: 1}, nil)
	rc.Upgrade(t, l)
	rc.Change(t, l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
	var err error
	if c.Pinned, err = follow.NewPinned(l, follow.Trust{Height: int64(l.Height())}, []follow.Through{&follow.HTTPBlocks{}}, time.Now, time.Hour, time.Minute); err != nil {
		t.Fatal(err)
	}
	before := c.Roster()
	c.Settings.MaxAnswer = 0
	if err := c.settle(); err == nil || c.Roster() != before {
		t.Fatalf("a rebuild that cannot take the new anchors: %v", err)
	}
	saved, err := follow.LoadSaved(c.headPath)
	if err != nil || saved.Head.Height != int64(l.Height()) {
		t.Fatalf("the trusted head is not kept while the anchors cannot be rebuilt: %+v %v", saved, err)
	}
}

func TestAStepKeepsTheClimbsResultBesideAFailedSettle(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	c := rosterChain(t, l, follow.Trust{Height: 1}, nil)
	rc.Upgrade(t, l)
	rc.Change(t, l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
	c.Settings.MaxAnswer = 0
	ok, err := c.climbed(true, nil)
	if !ok || err == nil {
		t.Fatalf("a climb that went up with a failed settle: %v %v", ok, err)
	}
	if _, err := c.climbed(false, follow.ErrDiverged); !follow.Fatal(err) || !strings.Contains(err.Error(), "anchors") {
		t.Fatalf("a fatal climb with a failed settle: %v", err)
	}
}

func TestRoundSettlesAfterItself(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	c := rosterChain(t, l, follow.Trust{Height: 1}, nil)
	rc.Upgrade(t, l)
	rc.Change(t, l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
	c.Settings.MaxAnswer = 0
	stopped, stop := context.WithCancel(context.Background())
	stop()
	keys, err := gate.Anchors(l.State())
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := c.Round(stopped, keys, l.Height); ok || err == nil || !strings.Contains(err.Error(), "anchors") {
		t.Fatalf("a round followed by a failed settle: %v %v", ok, err)
	}
}

func TestHeaderCheckStopsWithTheProcess(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	c := rosterChain(t, l, follow.Trust{Height: 1}, nil)
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	src, err := follow.NewHTTPBlocks("http://"+hold.Addr().String(), &http.Client{}, time.Minute, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Pinned.SetSources([]follow.Through{src}, nil); err != nil {
		t.Fatal(err)
	}
	stopped, stop := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, stop)
	c.Settings.Ctx, c.Settings.Check = stopped, time.Minute
	start := time.Now()
	if _, err := c.Check(l.Height()+1, [32]byte{1}); err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("a header check after the process stopped: %v after %v", err, time.Since(start))
	}
}

type changing struct{ change func() }

func (c changing) Ask(context.Context, []byte) ([]byte, error) {
	c.change()
	return nil, context.Canceled
}

func TestRoundTakesTheAnchorsItApplied(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	c := rosterChain(t, l, follow.Trust{Height: 1}, nil)
	rc.Upgrade(t, l)
	b := "https://203.0.113.2:443"
	c.Gate.SetEndpoints([]gate.Entry{{Name: bootURL, Endpoint: changing{func() {
		rc.Change(t, l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
	}}}})
	keys, err := gate.Anchors(l.State())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Round(context.Background(), keys, l.Height); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(c.Roster().URLs(), b) || !slices.Contains(tryNames(c.Gate), b) {
		t.Fatalf("the anchor added inside the round is not taken after it: %v", c.Roster().URLs())
	}
	k, err := c.Keys()
	if err != nil || len(k) != 2 {
		t.Fatalf("the anchor keys after the round: %v %v", k, err)
	}
}
