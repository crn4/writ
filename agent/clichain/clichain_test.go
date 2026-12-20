package clichain

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/roster/rostertest"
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
		if errors.Is(c.err, follow.ErrBelowBase) != (strings.Contains(err.Error(), "writ chain init") && strings.Contains(err.Error(), "did not answer, run the command again later")) {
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

func TestRootBelowTheBaseOnlyWhenEveryAnchorSaysSo(t *testing.T) {
	gone := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusGone) }))
	defer gone.Close()
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusGone) }))
	defer other.Close()
	ahead := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer ahead.Close()
	dead := "https://127.0.0.1:1"
	for _, c := range []struct {
		name  string
		rpc   []string
		below bool
	}{
		{"one anchor answers 410, another 404", []string{gone.URL, ahead.URL}, false},
		{"every anchor answers 410", []string{gone.URL, other.URL}, true},
		{"one anchor answers 410, another is down", []string{gone.URL, dead}, false},
		{"one anchor is down, the last answers 410", []string{dead, gone.URL}, false},
		{"the only anchor is down", []string{dead}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			rc := rostertest.New(t, "a")
			l := rc.Ledger(t, t.TempDir())
			ch := &Chain{Light: New().Light, Now: time.Now}
			k := &cli.Link{RPC: c.rpc, Timeout: 300 * time.Millisecond, MaxAnswer: 1 << 20, TLS: &tls.Config{InsecureSkipVerify: true}, TrustPeriod: time.Hour}
			_, err := ch.Root(context.Background(), l, k)
			if err == nil {
				t.Fatal("no error")
			}
			if errors.Is(err, cli.ErrUnreachable) == c.below || c.below && !errors.Is(err, follow.ErrBelowBase) || strings.Contains(err.Error(), "-trust HEIGHT:HASH with a block") != c.below {
				t.Fatalf("%v", err)
			}
		})
	}
}

func TestClientRefusesRedirects(t *testing.T) {
	reached := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached <- struct{}{} }))
	defer target.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	res, err := client(&cli.Link{TLS: &tls.Config{InsecureSkipVerify: true}}).Get(srv.URL + "/blocks")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusTemporaryRedirect || len(reached) != 0 {
		t.Fatalf("a redirect followed: %d", res.StatusCode)
	}
}

func TestBootBusyAnchors(t *testing.T) {
	busy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }))
	defer busy.Close()
	none := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer none.Close()
	for _, c := range []struct {
		name  string
		rpc   []string
		busy  bool
		tried bool
	}{
		{"every anchor busy", []string{busy.URL}, true, false},
		{"one busy, one without a snapshot", []string{busy.URL, none.URL}, true, false},
		{"no anchor has a snapshot", []string{none.URL}, false, false},
		{"after an interrupted start", []string{busy.URL}, true, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			rc := rostertest.New(t, "a")
			dir := filepath.Join(t.TempDir(), "chain")
			if c.tried {
				if err := os.MkdirAll(dir+".new", 0o700); err != nil {
					t.Fatal(err)
				}
				for _, f := range []string{dir + ".tried", filepath.Join(dir+".new", "x")} {
					if err := os.WriteFile(f, nil, 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			ch := &Chain{Light: New().Light, Now: time.Now}
			k := &cli.Link{RPC: c.rpc, Timeout: time.Second, MaxAnswer: 1 << 20, TLS: &tls.Config{InsecureSkipVerify: true}, TrustPeriod: time.Hour,
				TrustHeight: 5, MaxSnapshot: 1 << 20, SnapshotFor: 5 * time.Second}
			_, err := ch.Boot(context.Background(), dir, &rc.G, k)
			if errors.Is(err, cli.ErrBootBusy) != c.busy || err == nil {
				t.Fatalf("%v", err)
			}
			for _, left := range []string{dir, dir + ".tried", dir + ".new"} {
				if _, err := os.Lstat(left); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a failed boot left %s: %v", left, err)
				}
			}
		})
	}
}
