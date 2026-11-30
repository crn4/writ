package roster

import (
	"crypto/ed25519"
	"net/netip"
	"slices"
	"testing"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func pub(name string) op.PubKey {
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, name)
	return op.PubKey{Alg: sig.Ed25519, Bytes: ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)}
}

func endpointAt(ip string, port uint16, node byte) op.Endpoint {
	a := netip.MustParseAddr(ip)
	e := op.Endpoint{Port: port, P2PPort: port + 1, NodeID: [20]byte{node}}
	if a.Is4() {
		e.Addr.Size = 4
		b := a.As4()
		copy(e.Addr.Addr[:], b[:])
	} else {
		e.Addr = op.Address{Addr: a.As16(), Size: 16}
	}
	return e
}

func newState(t *testing.T, genesisAnchors int) *state.State {
	t.Helper()
	g := &state.Genesis{ChainID: []byte("writ-test"), Params: params.Default(), RootKeys: []op.PubKey{pub("root")}, Threshold: 1}
	for i := range genesisAnchors {
		g.Anchors = append(g.Anchors, op.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Freshness: pub("genesis " + string(rune('a'+i)))})
	}
	s, err := state.New(g)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func change(t *testing.T, s *state.State, remove []op.ValidatorKey, add ...op.Anchor) {
	t.Helper()
	rm, err := op.NewValidators(remove...)
	if err != nil {
		t.Fatal(err)
	}
	ad, err := op.NewAnchors(add...)
	if err != nil {
		t.Fatal(err)
	}
	s.SetAnchors(&rm, &ad, 1000)
}

func addressed(name string, v byte, ip string, port uint16) op.Anchor {
	return op.Anchor{Validator: op.ValidatorKey{v}, Freshness: pub(name), HasEndpoint: true, Endpoint: endpointAt(ip, port, v)}
}

func TestBuild(t *testing.T) {
	boot := FromConfig([]config.Anchor{
		{URL: "https://198.51.100.1:26660", Reflect: "198.51.100.1:26660", Relay: "198.51.100.1:26662"},
		{URL: "https://198.51.100.2:26660"},
	})
	idOf := func(name string) op.KeyID { return pub(name).ID() }
	cases := []struct {
		name    string
		genesis int
		changes func(t *testing.T, s *state.State)
		relay   uint16
		want    []Entry
		ignored int
	}{
		{"genesis only: the config", 2, func(*testing.T, *state.State) {}, 26662, []Entry{
			{URL: "https://198.51.100.1:26660", Reflect: netip.MustParseAddrPort("198.51.100.1:26660"), Relay: netip.MustParseAddrPort("198.51.100.1:26662")},
			{URL: "https://198.51.100.2:26660"},
		}, 0},
		{"added anchor beside a genesis one: both", 2, func(t *testing.T, s *state.State) {
			change(t, s, nil, addressed("c", 3, "203.0.113.3", 443))
		}, 26662, []Entry{
			{URL: "https://198.51.100.1:26660", Reflect: netip.MustParseAddrPort("198.51.100.1:26660"), Relay: netip.MustParseAddrPort("198.51.100.1:26662")},
			{URL: "https://198.51.100.2:26660"},
			{Anchor: idOf("c"), URL: "https://203.0.113.3:443", Reflect: netip.MustParseAddrPort("203.0.113.3:443"), Relay: netip.MustParseAddrPort("203.0.113.3:26662")},
		}, 0},
		{"no relay port: no relay from the state", 1, func(t *testing.T, s *state.State) {
			change(t, s, nil, addressed("c", 3, "2001:db8::3", 8443))
		}, 0, []Entry{
			{URL: "https://198.51.100.1:26660", Reflect: netip.MustParseAddrPort("198.51.100.1:26660"), Relay: netip.MustParseAddrPort("198.51.100.1:26662")},
			{URL: "https://198.51.100.2:26660"},
			{Anchor: idOf("c"), URL: "https://[2001:db8::3]:8443", Reflect: netip.MustParseAddrPort("[2001:db8::3]:8443")},
		}, 0},
		{"every anchor addressed: the config is ignored", 1, func(t *testing.T, s *state.State) {
			change(t, s, nil, addressed("c", 3, "203.0.113.3", 443), addressed("d", 4, "203.0.113.4", 443))
			change(t, s, []op.ValidatorKey{{1}})
		}, 26662, []Entry{
			{Anchor: idOf("c"), URL: "https://203.0.113.3:443", Reflect: netip.MustParseAddrPort("203.0.113.3:443"), Relay: netip.MustParseAddrPort("203.0.113.3:26662")},
			{Anchor: idOf("d"), URL: "https://203.0.113.4:443", Reflect: netip.MustParseAddrPort("203.0.113.4:443"), Relay: netip.MustParseAddrPort("203.0.113.4:26662")},
		}, 2},
		{"a config URL of an addressed anchor: the state's entry", 1, func(t *testing.T, s *state.State) {
			change(t, s, nil, addressed("c", 3, "198.51.100.2", 26660))
		}, 26662, []Entry{
			{URL: "https://198.51.100.1:26660", Reflect: netip.MustParseAddrPort("198.51.100.1:26660"), Relay: netip.MustParseAddrPort("198.51.100.1:26662")},
			{Anchor: idOf("c"), URL: "https://198.51.100.2:26660", Reflect: netip.MustParseAddrPort("198.51.100.2:26660"), Relay: netip.MustParseAddrPort("198.51.100.2:26662")},
		}, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := newState(t, c.genesis)
			c.changes(t, s)
			r := Build(s, boot, c.relay)
			if !slices.Equal(r.Entries, c.want) || r.Ignored != c.ignored {
				t.Fatalf("roster %+v ignored %d, want %+v ignored %d", r.Entries, r.Ignored, c.want, c.ignored)
			}
		})
	}
}

func TestLists(t *testing.T) {
	r := Roster{Entries: []Entry{
		{URL: "https://198.51.100.1:26660", Reflect: netip.MustParseAddrPort("198.51.100.1:26660"), Relay: netip.MustParseAddrPort("198.51.100.9:26662")},
		{URL: "https://198.51.100.2:26660", Relay: netip.MustParseAddrPort("198.51.100.9:26662")},
		{URL: "https://203.0.113.3:443", Reflect: netip.MustParseAddrPort("203.0.113.3:443"), Relay: netip.MustParseAddrPort("203.0.113.3:26662")},
	}}
	if got := r.URLs(); !slices.Equal(got, []string{"https://198.51.100.1:26660", "https://198.51.100.2:26660", "https://203.0.113.3:443"}) {
		t.Fatalf("urls %v", got)
	}
	if got := r.Reflectors(); !slices.Equal(got, []netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:26660"), netip.MustParseAddrPort("203.0.113.3:443")}) {
		t.Fatalf("reflectors %v", got)
	}
	if got := r.Relays(); !slices.Equal(got, []netip.AddrPort{netip.MustParseAddrPort("198.51.100.9:26662"), netip.MustParseAddrPort("203.0.113.3:26662")}) {
		t.Fatalf("relays %v", got)
	}
	o := r
	o.Entries = slices.Clone(r.Entries)
	if !r.Same(&o) {
		t.Fatal("a copy differs")
	}
	o.Entries[2].Relay = netip.AddrPort{}
	if r.Same(&o) || r.Same(nil) {
		t.Fatal("a changed roster is the same")
	}
}

func TestBuildFromAnAddressedGenesis(t *testing.T) {
	boot := FromConfig([]config.Anchor{{URL: "https://198.51.100.1:26660"}})
	var anchors []op.Anchor
	for i, name := range []string{"a", "b", "c"} {
		anchors = append(anchors, addressed(name, byte(i+1), "203.0.113."+string(rune('1'+i)), 26668))
	}
	s, err := state.New(&state.Genesis{ChainID: []byte("writ-test"), AppVersion: 1, Params: params.Default(), RootKeys: []op.PubKey{pub("root")}, Threshold: 1, Anchors: anchors})
	if err != nil {
		t.Fatal(err)
	}
	entry := func(name string, ip string) Entry {
		return Entry{Anchor: pub(name).ID(), URL: "https://" + ip + ":26668", Reflect: netip.MustParseAddrPort(ip + ":26668"), Relay: netip.MustParseAddrPort(ip + ":26662")}
	}
	r := Build(s, boot, 26662)
	want := []Entry{entry("a", "203.0.113.1"), entry("b", "203.0.113.2"), entry("c", "203.0.113.3")}
	if !slices.Equal(r.Entries, want) || r.Ignored != 1 {
		t.Fatalf("from the genesis: %+v ignored %d", r.Entries, r.Ignored)
	}
	change(t, s, []op.ValidatorKey{{3}})
	r = Build(s, boot, 26662)
	if !slices.Equal(r.Entries, want[:2]) || r.Ignored != 1 {
		t.Fatalf("after removing c: %+v ignored %d", r.Entries, r.Ignored)
	}
}
