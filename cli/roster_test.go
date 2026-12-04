package cli

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/crn4/writ/bundle"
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
