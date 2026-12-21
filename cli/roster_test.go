package cli

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func TestAnchorsFromTheState(t *testing.T) {
	r := newJoinRig(t, 1)
	c, err := r.s.e.chainConfig()
	if err != nil {
		t.Fatal(err)
	}
	rpc := c.RPC[0]
	r.grow(2)
	a1, a2 := "https://203.0.113.11:443", "https://203.0.113.12:443"
	synced := func() []string {
		t.Helper()
		r.s.run("chain sync")
		k := r.f.links[len(r.f.links)-1]
		if !slices.Equal(k.RPC, []string{rpc}) {
			t.Fatalf("the follower gets rpc %q, not the configured one", k.RPC)
		}
		return rosterURLs(r.ledger().State(), k.RPC)
	}
	if got := synced(); !slices.Equal(got, []string{rpc, a1, a2}) {
		t.Fatalf("beside the genesis anchor: %q", got)
	}
	boot := []bundle.Anchor{{URL: rpc, Relay: "198.51.100.1:26662"}}
	if got, err := rosterAnchors(r.ledger().State(), boot); err != nil || !slices.Equal(got, []bundle.Anchor{boot[0], {URL: a1, Relay: "203.0.113.11:26662"}, {URL: a2, Relay: "203.0.113.12:26662"}}) {
		t.Fatalf("devices' anchors %+v %v", got, err)
	}
	stale := []bundle.Anchor{boot[0], {URL: a1, Relay: "198.51.100.9:26662"}}
	if got, err := rosterAnchors(r.ledger().State(), stale); err != nil || !slices.Equal(got, []bundle.Anchor{boot[0], {URL: a1, Relay: "203.0.113.11:26662"}, {URL: a2, Relay: "203.0.113.12:26662"}}) {
		t.Fatalf("an addressed anchor's relay comes from the state: %+v %v", got, err)
	}
	if _, err := rosterAnchors(r.ledger().State(), []bundle.Anchor{boot[0], {URL: a1, Relay: "203.0.113.11:3478"}}); !errors.Is(err, bundle.ErrRelayPort) {
		t.Fatalf("relays on two ports beside an anchor without an address: %v", err)
	}
	l := r.ledger()
	gone := l.State().Control().Anchors[0].Validator
	rm, err := op.NewValidators(gone)
	if err != nil {
		t.Fatal(err)
	}
	at := uint64(rigStart + 31*params.Day)
	o := op.Op{NotAfter: at + params.Day, Kind: op.KindAnchorSet, Body: op.Body{AnchorSet: op.AnchorSet{Remove: rm}}}
	r.apply(at, rootEnvelope(t, r.s, l, &o))
	if n := len(r.ledger().State().Control().Anchors); n != 2 {
		t.Fatalf("%d anchors after the removal", n)
	}
	if got := synced(); !slices.Equal(got, []string{a1, a2}) {
		t.Fatalf("rpc holding only the removed anchor: %q", got)
	}
	if got, err := rosterAnchors(r.ledger().State(), boot); err != nil || !slices.Equal(got, []bundle.Anchor{{URL: a1, Relay: "203.0.113.11:26662"}, {URL: a2, Relay: "203.0.113.12:26662"}}) {
		t.Fatalf("devices' anchors after the removal %+v %v", got, err)
	}
	mixed := []bundle.Anchor{{URL: rpc, Relay: "198.51.100.1:26662"}, {URL: "https://198.51.100.2:26660", Relay: "198.51.100.2:443"}}
	if got, err := rosterAnchors(r.ledger().State(), mixed); !errors.Is(err, bundle.ErrRelayPort) {
		t.Fatalf("relays on different ports %+v %v", got, err)
	}
}

func TestChainJSONTrustPeriodWithinTenure(t *testing.T) {
	for _, c := range []struct {
		seconds int64
		ok      bool
	}{{30 * 24 * 3600, true}, {30*24*3600 + 1, false}, {3600, true}} {
		s := newShell(t)
		cfg := defaultChainConfig([]string{"https://198.51.100.1:26660"})
		cfg.TrustPeriodSeconds = c.seconds
		if err := os.MkdirAll(s.e.Config.Chain(), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := writeChainConfig(filepath.Join(s.e.Config.Chain(), chainFile), &cfg); err != nil {
			t.Fatal(err)
		}
		if _, err := s.e.chainConfig(); (err == nil) != c.ok {
			t.Fatalf("%d s: %v", c.seconds, err)
		}
	}
}

func TestTLSKeysFollowTheBlocksTheFollowerApplies(t *testing.T) {
	r := newJoinRig(t, 1)
	r.s.run("chain sync")
	link := r.f.links[len(r.f.links)-1]
	if link.Keys == nil {
		t.Fatal("the follower is given no way to take the keys")
	}
	r.grow(1)
	added := "https://" + r.dials["203.0.113.11:443"]
	ask := func() error {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: link.TLS}}
		defer c.CloseIdleConnections()
		res, err := c.Get(added + "/status")
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	if err := ask(); err == nil {
		t.Fatal("TLS to an anchor added after the keys were taken")
	}
	if err := link.Keys(r.ledger().State()); err != nil {
		t.Fatal(err)
	}
	if err := ask(); err != nil {
		t.Fatalf("TLS to an anchor of the applied blocks after the keys were taken again: %v", err)
	}
}

func TestChainBundleFromTheState(t *testing.T) {
	s := newShell(t, "a", "srv", "a1", "a2", "a3")
	s.grant("root", "", "a", adminCaps, 2, "90d")
	s.block("dev block")
	s.enroll("a", "root:1", "srv", "t1", "t1")
	s.block("dev block")
	s.devToChain(t)
	open := func() *ledger.Ledger {
		t.Helper()
		l, err := ledger.OpenTrackedFor(s.e.Config.Chain(), fold.Ed25519P256{}, fold.Rules)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	apply := func(at uint64, txs ...[]byte) {
		t.Helper()
		l := open()
		if err := l.ApplyAt(l.Height()+1, txs, at); err != nil {
			t.Fatal(err)
		}
	}
	t0 := open().Time()
	up := op.Op{NotAfter: t0 + params.Day, Kind: op.KindUpgrade, Body: op.Body{Upgrade: op.Upgrade{Version: 1, At: t0 + 20}}}
	apply(t0+10, rootEnvelope(t, s, open(), &up))
	apply(t0 + 30)
	for i, name := range []string{"a1", "a2", "a3"} {
		fk, err := s.e.public(name)
		if err != nil {
			t.Fatal(err)
		}
		k, err := s.e.private(name)
		if err != nil {
			t.Fatal(err)
		}
		ad, err := op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{0xa0, byte(i + 1)}, Freshness: fk, HasEndpoint: true,
			Endpoint: op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, byte(11 + i)}, Size: 4}, Port: 443, P2PPort: ncP2P, NodeID: [20]byte{0xa0, byte(i + 1)}}})
		if err != nil {
			t.Fatal(err)
		}
		at := t0 + 31 + uint64(i)
		o := op.Op{NotAfter: at + params.Day, Kind: op.KindAnchorSet, Body: op.Body{AnchorSet: op.AnchorSet{Add: ad}}}
		apply(at, rootEnvelope(t, s, open(), &o, &k))
	}
	c, err := s.e.chainConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(c.RPC) != 2 || len(open().State().Control().Anchors) != 4 {
		t.Fatalf("rpc %q, %d anchors", c.RPC, len(open().State().Control().Anchors))
	}
	dir := t.TempDir()
	bundleCmd := "chain bundle -server a:1.0 -endpoint 192.0.2.1:51820 "
	if _, err := s.exec(bundleCmd + "-relay 198.51.100.7:26662 -out " + filepath.Join(dir, "beside")); !errors.Is(err, ErrValue) || !strings.Contains(err.Error(), "one per anchor") {
		t.Fatalf("one relay for two rpc beside an anchor without an address: %v", err)
	}
	remove := func(v op.ValidatorKey, at uint64) {
		t.Helper()
		rm, err := op.NewValidators(v)
		if err != nil {
			t.Fatal(err)
		}
		o := op.Op{NotAfter: at + params.Day, Kind: op.KindAnchorSet, Body: op.Body{AnchorSet: op.AnchorSet{Remove: rm}}}
		apply(at, rootEnvelope(t, s, open(), &o))
	}
	listed := []bundle.Anchor{{URL: "https://198.51.100.1:26658", Relay: "198.51.100.1:26662"}, {URL: "https://198.51.100.2:26658", Relay: "198.51.100.2:26662"}}
	if out, err := s.exec(bundleCmd + "-rpc " + listed[0].URL + "," + listed[1].URL + " -relay " + listed[0].Relay + "," + listed[1].Relay + " -out " + filepath.Join(dir, "addressless")); err != nil {
		t.Fatalf("beside an anchor without an address: %v\n%s", err, out)
	}
	if c, err := s.e.chainConfig(); err != nil || !slices.Equal(c.Entry.anchors(), listed) {
		t.Fatalf("beside an anchor without an address the entry is the list given: %+v %v", c.Entry, err)
	}
	remove(op.ValidatorKey{0xa0, 3}, t0+40)
	l := open()
	c, err = s.e.chainConfig()
	if err != nil {
		t.Fatal(err)
	}
	raw, _, err := s.e.inviteBundle(l, Head{Height: l.Height() + 3, Hash: [32]byte{7}}, &c)
	if err != nil {
		t.Fatal(err)
	}
	n, err := bundle.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{listed[0].URL, listed[1].URL, "https://203.0.113.11:443", "https://203.0.113.12:443"}; !slices.Equal(n.URLs(), want) {
		t.Fatalf("writ invite after a removal beside an anchor without an address offers %q, want %q", n.URLs(), want)
	}
	remove(open().State().Control().Anchors[0].Validator, t0+32+31*params.Day)
	if as := open().State().Control().Anchors; len(as) != 2 || addressless(open().State()) {
		t.Fatalf("anchors after the removal %+v", as)
	}
	a1, a2 := "https://203.0.113.11:443", "https://203.0.113.12:443"
	for _, tc := range []struct {
		name, args string
		want       []bundle.Anchor
		err        error
	}{
		{"one relay", "-relay 198.51.100.7:26662", []bundle.Anchor{{URL: a1, Relay: "203.0.113.11:26662"}, {URL: a2, Relay: "203.0.113.12:26662"}}, nil},
		{"one relay per rpc of chain.json", "-relay 198.51.100.7:3478,", []bundle.Anchor{{URL: a1, Relay: "203.0.113.11:3478"}, {URL: a2, Relay: "203.0.113.12:3478"}}, nil},
		{"rpc of the removed anchor and three relays", "-rpc " + nowhere + " -relay 198.51.100.7:26662,,198.51.100.8:26662", []bundle.Anchor{{URL: a1, Relay: "203.0.113.11:26662"}, {URL: a2, Relay: "203.0.113.12:26662"}}, nil},
		{"no relay", "", []bundle.Anchor{{URL: a1}, {URL: a2}}, nil},
		{"relays on two ports", "-relay 198.51.100.7:26662,198.51.100.8:443", nil, bundle.ErrRelayPort},
		{"a relay in 100.64.0.0/10", "-relay 100.64.0.1:26662", nil, bundle.ErrRelay},
		{"a relay by name", "-relay relay.example:26662", nil, bundle.ErrRelay},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := s.e.chainConfig()
			if err != nil {
				t.Fatal(err)
			}
			out := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-"))
			printed, err := s.exec(bundleCmd + tc.args + " -out " + out)
			after, cerr := s.e.chainConfig()
			if cerr != nil {
				t.Fatal(cerr)
			}
			if tc.err != nil {
				if !errors.Is(err, tc.err) || !slices.Equal(before.Entry.anchors(), after.Entry.anchors()) {
					t.Fatalf("%v, want %v; entry %+v", err, tc.err, after.Entry)
				}
				return
			}
			if err != nil {
				t.Fatalf("%v\n%s", err, printed)
			}
			raw, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			n, err := bundle.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(after.Entry.anchors(), tc.want) || !slices.Equal(n.URLs(), []string{a1, a2}) || len(n.Relays()) != len(slices.DeleteFunc(slices.Clone(tc.want), func(a bundle.Anchor) bool { return a.Relay == "" })) {
				t.Fatalf("entry %+v, package %q %v", after.Entry.anchors(), n.URLs(), n.Relays())
			}
			l := open()
			invited, _, err := s.e.inviteBundle(l, Head{Height: l.Height() + 3, Hash: [32]byte{7}}, &after)
			if err != nil {
				t.Fatal(err)
			}
			m, err := bundle.Parse(invited)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(m.URLs(), n.URLs()) || !slices.Equal(m.Relays(), n.Relays()) {
				t.Fatalf("writ invite offers %q %v, chain bundle %q %v", m.URLs(), m.Relays(), n.URLs(), n.Relays())
			}
		})
	}
}
