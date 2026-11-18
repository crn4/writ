package chain

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/sig"
)

func TestFailedRoundLogged(t *testing.T) {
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
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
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
	ch, err := Open(Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness},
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
			t.Fatalf("a round against an anchor answering 503: %v %v", ok, err)
		}
	}
	want := `level=WARN msg="freshness round failed" asked=1 answered=1 counted=0 http=1 first="` + srv.URL + `: gate: the anchor answered 503"`
	if n := strings.Count(buf.String(), want); n != 1 {
		t.Fatalf("%d lines %q in the log:\n%s", n, want, buf.String())
	}
}
