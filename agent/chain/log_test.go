package chain

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/sig"
)

func TestFailedRoundLogged(t *testing.T) {
	for _, c := range []struct {
		name string
		code int
		body int
		want string
	}{
		{"503", http.StatusServiceUnavailable, 0, "http=1 first=\"%s: gate: the anchor answered 503\""},
		{"503 with a long body", http.StatusServiceUnavailable, 1<<18 + 10, "http=1 first=\"%s: gate: the anchor answered 503\""},
		{"200 with a body over the bound", http.StatusOK, 1<<18 + 10, "invalid=1 first=\"%s: anchortls: the answer is longer than allowed: over 262144 bytes\""},
	} {
		t.Run(c.name, func(t *testing.T) { failedRoundLogged(t, c.code, c.body, c.want) })
	}
}

func failedRoundLogged(t *testing.T, code, size int, wantTail string) {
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
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		w.Write(bytes.Repeat([]byte{'x'}, size))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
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
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 1, hex.EncodeToString(make([]byte, 32)), false
	var buf bytes.Buffer
	ch, err := Open(context.Background(), Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness},
		slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := gate.Anchors(ch.Ledger.State())
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if ok, err := ch.Gate.Round(context.Background(), keys, ch.Ledger.Height); ok || err != nil {
			t.Fatalf("a round against an anchor answering %d: %v %v", code, ok, err)
		}
	}
	want := `level=WARN msg="freshness round failed" asked=1 answered=1 counted=0 ` + fmt.Sprintf(wantTail, srv.URL)
	if n := strings.Count(buf.String(), want); n != 1 {
		t.Fatalf("%d lines %q in the log:\n%s", n, want, buf.String())
	}
}

func TestLedgerWithoutGenesisIsBuiltAgain(t *testing.T) {
	g := testGenesis()
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(dir, "chain", "ledger")
	if err := os.MkdirAll(ledgerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ledgerDir, "blocks"), []byte("torn"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "chain", headFile), []byte("old head"), 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 1, hex.EncodeToString(make([]byte, 32)), false
	var buf bytes.Buffer
	ch, err := Open(context.Background(), Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: "https://192.0.2.1:26660"}}, Light: d.Light, Freshness: d.Freshness},
		slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatalf("%v\n%s", err, buf.String())
	}
	if ch.Ledger.Height() != 0 || !strings.Contains(buf.String(), "the ledger directory has no genesis") {
		t.Fatalf("height %d:\n%s", ch.Ledger.Height(), buf.String())
	}
}

func TestOpenStopsTheSnapshotAttemptWithItsContext(t *testing.T) {
	g := testGenesis()
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), true
	d.Light.SnapshotFor, d.Light.Timeout = config.Duration(time.Minute), config.Duration(time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	var buf bytes.Buffer
	start := time.Now()
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: "https://" + hold.Addr().String()}}, Light: d.Light, Freshness: d.Freshness}
	opened := make(chan error, 1)
	go func() {
		_, err := Open(ctx, p, slog.New(slog.NewTextHandler(&buf, nil)))
		opened <- err
	}()
	select {
	case err := <-opened:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("a cancelled start: %v\n%s", err, buf.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the snapshot attempt did not stop with its context")
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Fatalf("the snapshot attempt ran %v after its context was cancelled:\n%s", took, buf.String())
	}
	for _, left := range []string{"ledger", "ledger.new", "ledger.tried"} {
		if _, err := os.Lstat(filepath.Join(p.Dir, left)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("a cancelled start left %s: %v", left, err)
		}
	}
	p.Light.SnapshotFor = config.Duration(300 * time.Millisecond)
	buf.Reset()
	again, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	if _, err := Open(again, p, slog.New(slog.NewTextHandler(&buf, nil))); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(buf.String(), "asking the anchors again") || strings.Contains(buf.String(), "replayed from the genesis") {
		t.Fatalf("the next start does not keep asking for a snapshot: %v\n%s", err, buf.String())
	}
	if _, err := os.Lstat(filepath.Join(p.Dir, "ledger")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a start that got no snapshot left a ledger: %v", err)
	}
}

func TestOpenReportsTheSnapshotWait(t *testing.T) {
	g := testGenesis()
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := closed.Addr().String()
	closed.Close()
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), true
	d.Light.SnapshotFor, d.Light.RetryPause, d.Light.RetryMax = config.Duration(time.Second), config.Duration(10*time.Millisecond), config.Duration(20*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var mu sync.Mutex
	var events []string
	p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: "https://" + addr}}, Light: d.Light, Freshness: d.Freshness,
		Waiting: func(on bool, err error) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, fmt.Sprint(on, err != nil))
			if on && err != nil {
				cancel()
			}
		}}
	if _, err := Open(ctx, p, slog.New(slog.DiscardHandler)); !errors.Is(err, context.Canceled) {
		t.Fatalf("open: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(events) < 3 || events[0] != "true false" || events[1] != "true true" || events[len(events)-1] != "false false" {
		t.Fatalf("the wait reported %v", events)
	}
}

func TestALedgerWithoutGenesisIsAFirstStart(t *testing.T) {
	g := testGenesis()
	srv, asked := anchorOfTheGenesis(t, g.ChainID, http.StatusNotFound)
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	ledgerDir := filepath.Join(dir, "chain", "ledger")
	if err := os.MkdirAll(ledgerDir, 0o700); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), true
	var buf bytes.Buffer
	ch, err := Open(context.Background(), Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness},
		slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatalf("%v\n%s", err, buf.String())
	}
	logged := buf.String()
	if asked.Load() == 0 || !strings.Contains(logged, "the ledger directory has no genesis") || !strings.Contains(logged, "not started from a snapshot; the ledger is replayed from the genesis") ||
		strings.Contains(logged, "the ledger stays below the trusted block") || ch.Ledger.Height() != 0 || !ch.strandable || ch.fails != 0 {
		t.Fatalf("a ledger directory without a genesis did not start as a first start: %d asks, strandable %v, failed %d\n%s", asked.Load(), ch.strandable, ch.fails, logged)
	}
}
