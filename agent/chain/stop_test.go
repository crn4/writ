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

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/sig"
)

func TestAStoppedStartBelowTheTrustedBlockIsTriedAgain(t *testing.T) {
	g := testGenesis()
	s := sha256.Sum256([]byte("fresh"))
	key, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	cert, err := anchortls.New(&key, pub("fresh").ID(), []byte(g.ChainID), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var hang atomic.Bool
	hit := make(chan struct{}, 1)
	quit := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/blocks"):
			w.WriteHeader(http.StatusGone)
		case strings.HasSuffix(r.URL.Path, "/snapshot") && hang.Load():
			select {
			case hit <- struct{}{}:
			default:
			}
			io.Copy(io.Discard, r.Body)
			select {
			case <-r.Context().Done():
			case <-quit:
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	defer close(quit)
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
	d.Light.SnapshotFor, d.Light.Timeout = config.Duration(30*time.Second), config.Duration(10*time.Second)
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness}
	if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	p.Light.Snapshot = true
	hang.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-hit; cancel() }()
	if _, err := Open(ctx, p, slog.New(slog.DiscardHandler)); !errors.Is(err, context.Canceled) {
		t.Fatalf("a start stopped below the base: %v", err)
	}
	for _, name := range []string{"ledger.tried", "ledger.new", "ledger.old"} {
		if _, err := os.Lstat(filepath.Join(p.Dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a stopped start left %s: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(p.Dir, "ledger", "genesis.json")); err != nil {
		t.Fatalf("a stopped start did not keep the ledger: %v", err)
	}
	hang.Store(false)
	for range 2 {
		var buf bytes.Buffer
		if _, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(&buf, nil))); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "no ledger taken from a snapshot; the ledger stays below the trusted block") {
			t.Fatalf("a ledger below the trusted block is not tried again after a stopped start:\n%s", buf.String())
		}
	}
}

type idleCounter struct{ closed int }

func (i *idleCounter) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("down")
}
func (i *idleCounter) CloseIdleConnections() { i.closed++ }

func TestIdleConnectionsCloseWhenTimeIsKnown(t *testing.T) {
	idle := &idleCounter{}
	c := &Live{HTTP: &http.Client{Transport: idle}}
	for _, timed := range []bool{false, true, true, false, true} {
		if c.NoteTimed(timed) != timed {
			t.Fatal("noteTimed changed the answer")
		}
	}
	if idle.closed != 2 {
		t.Fatalf("idle connections closed %d times on two steps to a known time", idle.closed)
	}
}

func TestOpenDialsNoAnchor(t *testing.T) {
	gb, err := genesis.Marshal(testGenesis())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	var dialed atomic.Int64
	dial := func(context.Context, string, string) (net.Conn, error) {
		dialed.Add(1)
		return nil, errors.New("no network in Open")
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 1, hex.EncodeToString(make([]byte, 32)), false
	if _, err := Open(context.Background(), Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: "https://192.0.2.1:26660"}}, Light: d.Light, Freshness: d.Freshness, Dial: dial},
		slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	if n := dialed.Load(); n != 0 {
		t.Fatalf("Open dialed %d times before its gate exists", n)
	}
}

func anchorServer(t *testing.T, notAfter time.Time) (*httptest.Server, string) {
	t.Helper()
	g := testGenesis()
	s := sha256.Sum256([]byte("fresh"))
	key, err := sig.NewPrivateKey(sig.Ed25519, s[:])
	if err != nil {
		t.Fatal(err)
	}
	cert, err := anchortls.New(&key, pub("fresh").ID(), []byte(g.ChainID), notAfter.Add(-2*time.Hour), notAfter, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	return srv, gen
}

func openAt(t *testing.T, srv *httptest.Server, gen, dir string) *Chain {
	t.Helper()
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 1, hex.EncodeToString(make([]byte, 32)), false
	c, err := Open(context.Background(), Params{Genesis: gen, Dir: dir, Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNodeChecksAnchorsOnTheGatesTime(t *testing.T) {
	srv, gen := anchorServer(t, time.Now().Add(-time.Minute))
	c := openAt(t, srv, gen, filepath.Join(t.TempDir(), "chain"))
	res, err := c.HTTP.Get(srv.URL + "/status")
	if err != nil {
		t.Fatalf("a binding expired by the wall clock but not by the gate's time is refused: %v", err)
	}
	res.Body.Close()
}

func grantedAt(t *testing.T, at time.Time) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "chain")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	boot, err := clock.System{}.Boot()
	if err != nil {
		t.Fatal(err)
	}
	secs, err := clock.System{}.Seconds()
	if err != nil {
		t.Fatal(err)
	}
	st := fresh.RuleState{Boot: boot, Grant: fresh.Grant{OK: true, Height: 1, Time: uint64(time.Now().Unix()), Base: fresh.Base{OK: true, Boot: boot, Clock: secs, Offset: at.Unix() - int64(secs)}}}
	if err := os.WriteFile(filepath.Join(dir, freshFile), st.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestNodeRefusesABindingExpiredOnTheGatesTime(t *testing.T) {
	srv, gen := anchorServer(t, time.Now().Add(time.Hour))
	c := openAt(t, srv, gen, grantedAt(t, time.Now().Add(2*time.Hour)))
	if !c.Gate.Timed() {
		t.Fatal("a saved grant of this boot does not give the time")
	}
	if _, err := c.HTTP.Get(srv.URL + "/status"); !errors.Is(err, anchortls.ErrExpired) {
		t.Fatalf("a binding expired by the gate's time: %v", err)
	}
}

func TestStepClosesIdleConnectionsOnceTimed(t *testing.T) {
	srv, gen := anchorServer(t, time.Now().Add(time.Hour))
	c := openAt(t, srv, gen, grantedAt(t, time.Now()))
	if !c.Gate.Timed() {
		t.Fatal("a saved grant of this boot does not give the time")
	}
	idle := &idleCounter{}
	c.HTTP.Transport = idle
	c.Step(context.Background())
	c.Step(context.Background())
	if idle.closed != 1 {
		t.Fatalf("idle connections closed %d times on one step to a known time", idle.closed)
	}
}
