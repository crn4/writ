package mobile

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/state"
)

func TestPhoneBesideTrustsTheAnchorsOfTheLedger(t *testing.T) {
	g := testGenesis(t)
	key := seeded(t, "other")
	cert, err := anchortls.New(&key, pubOf(&key).ID(), []byte(g.ChainID), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), rand.Reader)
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
	other, err := anchortls.Pinned([]genesis.Key{genesis.KeyOf(pubOf(&key))})
	if err != nil {
		t.Fatal(err)
	}
	ledgerAnchors = func(*state.State) ([]fresh.Anchor, error) { return other, nil }
	t.Cleanup(func() { ledgerAnchors = gate.Anchors })
	fr, server := seeded(t, "freshness"), seeded(t, "server")
	b := makeBundle(t, g, srv.URL, []genesis.Key{genesis.KeyOf(pubOf(&fr))}, 5, [32]byte{1}, pubOf(&server), netip.MustParseAddrPort("127.0.0.1:51820"), "server.infra.writ.internal")
	k := newKeys(t)
	dir := t.TempDir()
	addr := address(t, b, k)
	for i, settings := range []string{
		`{"memory_limit": 0, "procs": 0, "snapshot": false, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`,
		`{"memory_limit": 0, "procs": 0, "snapshot": true, "snapshot_timeout": "2s", "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
		if err != nil {
			t.Fatal(err)
		}
		c.Stop()
		if i == 0 && asked.Load() != 0 {
			t.Fatal("a phone with snapshots off asked for a snapshot")
		}
		if i == 1 && c.root.trust.Height == 5 {
			t.Fatal("a start beside the ledger that took no snapshot kept the package's trusted block as its own")
		}
	}
	if asked.Load() == 0 {
		t.Fatal("a start beside the ledger did not ask an anchor of the ledger for a snapshot")
	}
}

func TestPhoneBesideAsksTheAnchorsOfTheLedgersState(t *testing.T) {
	g := testGenesis(t)
	g.AppVersion = 1
	g.Anchors[0].Endpoint = "203.0.113.7:26660/26666/0102030405060708090a0b0c0d0e0f1011121314"
	fr, server := seeded(t, "freshness"), seeded(t, "server")
	cert, err := anchortls.New(&fr, pubOf(&fr).ID(), []byte(g.ChainID), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), rand.Reader)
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
	snapshotDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "203.0.113.7:26660" {
			addr = at
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	t.Cleanup(func() { snapshotDial = nil })
	b := makeBundle(t, g, "https://127.0.0.1:1", []genesis.Key{genesis.KeyOf(pubOf(&fr))}, 5, [32]byte{1}, pubOf(&server), netip.MustParseAddrPort("127.0.0.1:51820"), "server.infra.writ.internal")
	k := newKeys(t)
	dir := t.TempDir()
	addr := address(t, b, k)
	for i, settings := range []string{
		`{"memory_limit": 0, "procs": 0, "snapshot": false, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`,
		`{"memory_limit": 0, "procs": 0, "snapshot": true, "snapshot_timeout": "2s", "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(settings), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
		if err != nil {
			t.Fatal(err)
		}
		c.Stop()
		if i == 0 && asked.Load() != 0 {
			t.Fatal("a phone with snapshots off asked for a snapshot")
		}
	}
	if asked.Load() == 0 {
		t.Fatal("a start beside the ledger did not ask the anchor at its address in the state")
	}
}
