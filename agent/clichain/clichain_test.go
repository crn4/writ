package clichain

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/roster/rostertest"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		err         error
		unreachable bool
		hint        bool
	}{
		{errors.New("connection refused"), true, false},
		{follow.ErrBlock, true, false},
		{follow.ErrSource, true, false},
		{fmt.Errorf("%w: %w", follow.ErrDiverged, follow.ErrWithheld), false, false},
		{ledger.ErrBroken, false, false},
		{follow.ErrConflict, false, false},
		{follow.ErrRoot, false, false},
		{fmt.Errorf("%w: %w", follow.ErrPending, follow.ErrWithheld), true, false},
		{follow.ErrNoHeads, true, false},
		{follow.ErrOld, false, true},
		{follow.ErrExpired, false, true},
		{follow.ErrBelowBase, false, false},
	} {
		err := classify(c.err)
		if !errors.Is(err, c.err) || errors.Is(err, cli.ErrUnreachable) != c.unreachable || strings.Contains(err.Error(), "writ chain trust") != c.hint {
			t.Fatalf("%v: %v", c.err, err)
		}
		if errors.Is(c.err, follow.ErrBelowBase) != strings.Contains(err.Error(), "writ chain init") {
			t.Fatalf("%v: %v", c.err, err)
		}
	}
}

func TestAgedHome(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	rc.Pass(t, l, 1)
	home := time.Unix(int64(l.Time()), 0)
	unreachable := fmt.Errorf("%w: no anchor answered", cli.ErrUnreachable)
	for _, c := range []struct {
		name string
		now  time.Time
		err  error
		hint bool
	}{
		{"unreachable, the home within the tenure", home.Add(30 * 24 * time.Hour), unreachable, false},
		{"unreachable, the home older than the tenure", home.Add(30*24*time.Hour + time.Second), unreachable, true},
		{"another error, the home older than the tenure", home.Add(60 * 24 * time.Hour), follow.ErrConflict, false},
	} {
		ch := &Chain{Now: func() time.Time { return c.now }}
		err := ch.aged(l, c.err)
		if !errors.Is(err, c.err) || strings.Contains(err.Error(), "writ chain init -genesis FILE -rpc URLS -trust HEIGHT:HASH") != c.hint {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

func TestRosterOfTheHome(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	rc.Upgrade(t, l)
	rpc := []string{"https://198.51.100.1:26660"}
	if got := rosterOf(l, rpc); !slices.Equal(got, rpc) {
		t.Fatalf("the genesis anchor: %q", got)
	}
	rc.Change(t, l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
	if got := rosterOf(l, rpc); !slices.Equal(got, append(rpc, "https://203.0.113.2:443")) {
		t.Fatalf("an added anchor: %q", got)
	}
	rc.Pass(t, l, 31*params.Day)
	rc.Change(t, l, []string{"a"})
	if got := rosterOf(l, rpc); !slices.Equal(got, []string{"https://203.0.113.2:443"}) {
		t.Fatalf("rpc holding only the removed anchor: %q", got)
	}
}

func TestRootAsksTheAnchorsOfTheHome(t *testing.T) {
	dead := "https://127.0.0.1:1"
	for _, c := range []struct {
		name     string
		grow     bool
		asked    string
		notAsked string
	}{
		{"the genesis anchor at rpc", false, "127.0.0.1:1", "203.0.113.2:443"},
		{"every anchor with an address: rpc is not asked", true, "203.0.113.2:443", "127.0.0.1:1"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rc := rostertest.New(t, "a")
			l := rc.Ledger(t, t.TempDir())
			if c.grow {
				rc.Upgrade(t, l)
				rc.Change(t, l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
				rc.Pass(t, l, 31*params.Day)
				rc.Change(t, l, []string{"a"})
			}
			ch := &Chain{Light: New().Light, Now: time.Now}
			k := &cli.Link{RPC: []string{dead}, Timeout: 300 * time.Millisecond, MaxAnswer: 1 << 20, TLS: &tls.Config{}, TrustPeriod: time.Hour}
			_, err := ch.Root(context.Background(), l, k)
			if err == nil || !strings.Contains(err.Error(), c.asked) || strings.Contains(err.Error(), c.notAsked) {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestMovedTakesTheKeysAndTheAnchorsOfTheHome(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	rc.Upgrade(t, l)
	taken := 0
	k := &cli.Link{RPC: []string{"https://198.51.100.1:26660"}, Timeout: time.Second, MaxAnswer: 1 << 20, TLS: &tls.Config{},
		Keys: func(*state.State) error { taken++; return nil }}
	hc := client(k)
	urls := rosterOf(l, k.RPC)
	sources, tips, err := links(hc, k, urls, 1<<10)
	if err != nil {
		t.Fatal(err)
	}
	p, err := follow.NewPinned(l, follow.Trust{Height: int64(l.Height())}, sources, time.Now, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.SetSources(sources, tips); err != nil {
		t.Fatal(err)
	}
	f := &following{l: l, k: k, hc: hc, p: p, urls: urls, maxStatus: 1 << 10}
	rc.Change(t, l, nil, rostertest.Added{Name: "b", At: netip.MustParseAddrPort("203.0.113.2:443")})
	f.moved()
	if taken != 1 || !slices.Equal(f.urls, []string{"https://198.51.100.1:26660", "https://203.0.113.2:443"}) || len(p.Tips()) != 2 {
		t.Fatalf("after a block that adds an anchor: keys taken %d times, anchors %q, %d tips", taken, f.urls, len(p.Tips()))
	}
	rc.Pass(t, l, 1)
	f.moved()
	if taken != 2 || len(f.urls) != 2 {
		t.Fatalf("after a block that keeps the anchor list: keys taken %d times, anchors %q", taken, f.urls)
	}
}
