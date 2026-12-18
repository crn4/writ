package chain

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func anchorOutsideTheGenesis(t *testing.T, chainID string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	s := sha256.Sum256([]byte("other"))
	key, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	cert, err := anchortls.New(&key, pub("other").ID(), []byte(chainID), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/snapshot"):
			asked.Add(1)
			w.WriteHeader(http.StatusTooManyRequests)
		case strings.HasSuffix(r.URL.Path, "/blocks"):
			w.WriteHeader(http.StatusGone)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &asked
}

func TestBesideTrustsTheAnchorsOfTheLedger(t *testing.T) {
	g := testGenesis()
	srv, asked := anchorOutsideTheGenesis(t, g.ChainID)
	d := config.Default()
	d.Light.SnapshotFor, d.Light.Timeout = config.Duration(time.Second), config.Duration(5*time.Second)
	p := Params{Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness}
	s, err := snapshotOf(&p, g, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s.Rounds = 1
	other, err := anchortls.Pinned([]genesis.Key{genesis.KeyOf(pub("other"))})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "ledger")
	root := follow.Trust{Height: 5}
	if _, err := s.Beside(context.Background(), dir, root, 0, nil, nil); err != nil || asked.Load() != 0 {
		t.Fatalf("an anchor outside the genesis and the pins was asked for a snapshot %d times: %v", asked.Load(), err)
	}
	if _, err := s.Beside(context.Background(), dir, root, 0, other, nil); err != nil || asked.Load() == 0 {
		t.Fatalf("an anchor of the ledger was not asked for a snapshot: %v", err)
	}
}

func TestBesideWithAnchorsNoTransportTrustsKeepsRunning(t *testing.T) {
	g := testGenesis()
	srv, _ := anchorOutsideTheGenesis(t, g.ChainID)
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), false
	d.Light.SnapshotFor, d.Light.Timeout = config.Duration(300*time.Millisecond), config.Duration(5*time.Second)
	d.Light.StrandedPause = config.Duration(50 * time.Millisecond)
	d.Light.RetryPause, d.Light.RetryMax, d.Light.BesideRounds = config.Duration(50*time.Millisecond), config.Duration(100*time.Millisecond), 2
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	p.Light.Snapshot = true
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var buf bytes.Buffer
	ch, err := Open(ctx, p, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil || !ch.strandable {
		t.Fatalf("a start beside the ledger with anchors no transport trusts: %v\n%s", err, buf.String())
	}
	anchors, err := gate.Anchors(ch.Ledger.State())
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		ch.Round(ctx, anchors, ch.Ledger.Height)
		if _, err := ch.Step(ctx); errors.Is(err, follow.ErrStranded) {
			t.Fatalf("a node whose anchors no transport trusts stopped: %v", err)
		}
	}
}

func TestOpenBesideTrustsTheAnchorsOfTheLedger(t *testing.T) {
	g := testGenesis()
	srv, asked := anchorOutsideTheGenesis(t, g.ChainID)
	other, err := anchortls.Pinned([]genesis.Key{genesis.KeyOf(pub("other"))})
	if err != nil {
		t.Fatal(err)
	}
	ledgerAnchors = func(*state.State) ([]fresh.Anchor, error) { return other, nil }
	t.Cleanup(func() { ledgerAnchors = gate.Anchors })
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), false
	d.Light.SnapshotFor, d.Light.Timeout, d.Light.BesideRounds = config.Duration(time.Second), config.Duration(5*time.Second), 1
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	p.Light.Snapshot = true
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil || asked.Load() == 0 {
		t.Fatalf("a start beside the ledger did not ask an anchor of the ledger for a snapshot: %v", err)
	}
}

func TestOpenBesideAsksTheAnchorsOfTheLedgersState(t *testing.T) {
	g := testGenesis()
	g.AppVersion = 1
	g.Anchors[0].Endpoint = "203.0.113.7:26660/26666/0102030405060708090a0b0c0d0e0f1011121314"
	k := sha256.Sum256([]byte("fresh"))
	key, err := sig.NewPrivateKey(sig.Ed25519, k[:])
	if err != nil {
		t.Fatal(err)
	}
	cert, err := anchortls.New(&key, pub("fresh").ID(), []byte(g.ChainID), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if strings.HasSuffix(r.URL.Path, "/snapshot") {
			asked.Add(1)
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	at := srv.Listener.Addr().String()
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "203.0.113.7:26660" {
			addr = at
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), false
	d.Light.SnapshotFor, d.Light.Timeout, d.Light.BesideRounds = config.Duration(time.Second), config.Duration(5*time.Second), 1
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: "https://127.0.0.1:1"}}, Light: d.Light, Freshness: d.Freshness, Dial: dial}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	p.Light.Snapshot = true
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil || asked.Load() == 0 {
		t.Fatalf("a start beside the ledger did not ask the anchor at its address in the state: %v", err)
	}
}

func anchorOfTheGenesis(t *testing.T, chainID string, status int) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	k := sha256.Sum256([]byte("fresh"))
	key, err := sig.NewPrivateKey(sig.Ed25519, k[:])
	if err != nil {
		t.Fatal(err)
	}
	cert, err := anchortls.New(&key, pub("fresh").ID(), []byte(chainID), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var asked atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if strings.HasSuffix(r.URL.Path, "/snapshot") {
			asked.Add(1)
			w.WriteHeader(status)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &asked
}

func besideOpen(t *testing.T, g *genesis.Genesis, urls []string, dial func(ctx context.Context, network, addr string) (net.Conn, error)) *Chain {
	t.Helper()
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), false
	d.Light.SnapshotFor, d.Light.Timeout, d.Light.BesideRounds = config.Duration(time.Second), config.Duration(5*time.Second), 2
	d.Light.RetryPause, d.Light.RetryMax, d.Light.StrandedPause = config.Duration(10*time.Millisecond), config.Duration(20*time.Millisecond), config.Duration(50*time.Millisecond)
	var anchors []config.Anchor
	for _, u := range urls {
		anchors = append(anchors, config.Anchor{URL: u})
	}
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: anchors, Light: d.Light, Freshness: d.Freshness, Dial: dial}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	p.Light.Snapshot = true
	ch, err := Open(context.Background(), p, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return ch
}

func TestBesideWithoutASnapshot(t *testing.T) {
	g := testGenesis()
	srv, _ := anchorOfTheGenesis(t, g.ChainID, http.StatusNotFound)
	for _, tc := range []struct {
		name       string
		urls       []string
		strandable bool
	}{
		{"every anchor has no snapshot", []string{srv.URL}, true},
		{"one anchor has no snapshot, one is silent", []string{srv.URL, "https://127.0.0.1:1"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if ch := besideOpen(t, g, tc.urls, nil); ch.strandable != tc.strandable || ch.fails != 1 || ch.strandedPause != 100*time.Millisecond {
				t.Fatalf("strandable %v after %d failed attempts, pause %v", ch.strandable, ch.fails, ch.strandedPause)
			}
		})
	}
}

func TestBesideAsksTheConfiguredAnchorsToo(t *testing.T) {
	g := testGenesis()
	g.AppVersion = 1
	g.Anchors[0].Endpoint = "203.0.113.7:26660/26666/0102030405060708090a0b0c0d0e0f1011121314"
	srv, asked := anchorOfTheGenesis(t, g.ChainID, http.StatusTooManyRequests)
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "203.0.113.7:26660" {
			return nil, errors.New("unreachable")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	besideOpen(t, g, []string{srv.URL}, dial)
	if asked.Load() == 0 {
		t.Fatal("a start beside the ledger did not ask the configured anchor")
	}
}
