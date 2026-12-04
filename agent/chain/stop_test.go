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
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/sig"
)

func TestAStoppedStartBelowTheBaseIsTriedAgain(t *testing.T) {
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
	if _, err := os.Lstat(filepath.Join(p.Dir, strandedFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a stopped start left the record of its attempt: %v", err)
	}
	hang.Store(false)
	for i := range 2 {
		var buf bytes.Buffer
		if _, err := Open(context.Background(), p, slog.New(slog.NewTextHandler(&buf, nil))); err != nil {
			t.Fatal(err)
		}
		if i == 1 && !strings.Contains(buf.String(), "the anchors no longer hold the blocks above the ledger") {
			t.Fatalf("a ledger below the base is not tried again after a stopped start:\n%s", buf.String())
		}
	}
}
