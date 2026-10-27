package cli

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
)

func (s *shell) asChain(t *testing.T, rpc string) *ledger.Ledger {
	t.Helper()
	g := s.ledger().Genesis()
	if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
		t.Fatal(err)
	}
	if err := ledger.Init(s.e.Config.Chain(), &g); err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`{"rpc": %q, "timeout_seconds": 2, "max_lag_seconds": 60, "poll_ms": 10}`, rpc)
	if err := os.WriteFile(filepath.Join(s.e.Config.Chain(), chainFile), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := s.e.verifier()
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(s.e.Config.Chain(), v)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func rpcServer(t *testing.T, sh *shell, height int, hashes map[int]string) *httptest.Server {
	t.Helper()
	return rpcServerAs(t, sh, "anchor", height, hashes)
}

func rpcServerAs(t *testing.T, sh *shell, signer string, height int, hashes map[int]string) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			fmt.Fprintf(w, `{"result":{"sync_info":{"latest_block_height":"%d"}}}`, height)
		case "/block":
			var h int
			fmt.Sscan(r.URL.Query().Get("height"), &h)
			fmt.Fprintf(w, `{"result":{"block":{"header":{"height":"%d","time":"2027-01-15T08:00:%02dZ","app_hash":"%s"},"data":{"txs":[]}}}}`,
				h, h, hashes[h])
		default:
			http.NotFound(w, r)
		}
	}))
	key, err := sh.e.private(signer)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := sh.e.public(signer)
	if err != nil {
		t.Fatal(err)
	}
	g := sh.ledger().Genesis()
	cert, err := anchortls.New(&key, pub.ID(), []byte(g.ChainID), time.Now(), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestChainTimeIsChecked(t *testing.T) {
	s := newShell(t, "a")
	s.asChain(t, "https://127.0.0.1:1")
	grant := "op grant -as root -subject a -label a -caps grant:t1 -limit 1 -term 1d"
	s.e.Now = func() uint64 { return genesisTime + 1000 }
	if _, err := s.exec(grant); err == nil || !strings.Contains(err.Error(), "differs from the clock") {
		t.Fatalf("a stale chain: %v", err)
	}
	s.e.Now = func() uint64 { return genesisTime + 10 }
	if out, err := s.exec(grant); err != nil || !strings.Contains(out, "chain not reachable") || !strings.Contains(out, "queued") {
		t.Fatalf("a current chain: %v\n%s", err, out)
	}
}

func TestFollowFailsClosed(t *testing.T) {
	s := newShell(t)
	l := s.asChain(t, "https://127.0.0.1:1")
	genesisHash := l.State().AppHash()
	good := hex.EncodeToString(genesisHash[:])
	bad := strings.Repeat("00", 32)
	for _, c := range []struct {
		name   string
		hashes map[int]string
	}{
		{"genesis", map[int]string{1: bad, 2: good}},
		{"next header", map[int]string{1: good, 2: bad}},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newShell(t)
			srv := rpcServer(t, s, 3, c.hashes)
			l := s.asChain(t, srv.URL)
			err := s.e.follow(l)
			if !errors.Is(err, ledger.ErrDiverged) || errors.Is(err, errUnreachable) {
				t.Fatalf("follow: %v", err)
			}
			if _, err := s.e.ledger(); !errors.Is(err, ledger.ErrDiverged) {
				t.Fatalf("a diverged chain was used: %v", err)
			}
		})
	}
	s = newShell(t)
	l = s.asChain(t, "https://127.0.0.1:1")
	g := l.Genesis()
	ref := filepath.Join(t.TempDir(), "ref")
	if err := ledger.Init(ref, &g); err != nil {
		t.Fatal(err)
	}
	v, err := s.e.verifier()
	if err != nil {
		t.Fatal(err)
	}
	rl, err := ledger.Open(ref, v)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rl.Block(nil, genesisTime+1); err != nil {
		t.Fatal(err)
	}
	after := rl.State().AppHash()
	first := l.State().AppHash()
	srv := rpcServer(t, s, 2, map[int]string{1: hex.EncodeToString(first[:]), 2: hex.EncodeToString(after[:])})
	writeRPC(t, s, srv.URL)
	if err := s.e.follow(l); err != nil || l.Height() != 1 {
		t.Fatalf("follow: %v at %d", err, l.Height())
	}
	srv.Close()
	if err := s.e.follow(l); !errors.Is(err, errUnreachable) {
		t.Fatalf("a closed anchor: %v", err)
	}
}

func writeRPC(t *testing.T, s *shell, rpc string) {
	t.Helper()
	cfg := fmt.Sprintf(`{"rpc": %q, "timeout_seconds": 2, "max_lag_seconds": 60, "poll_ms": 10}`, rpc)
	if err := os.WriteFile(filepath.Join(s.e.Config.Chain(), chainFile), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestPinnedAnchorKey(t *testing.T) {
	s := newShell(t, "a")
	srv := rpcServerAs(t, s, "a", 3, map[int]string{1: strings.Repeat("00", 32)})
	l := s.asChain(t, srv.URL)
	if err := s.e.follow(l); !errors.Is(err, errUnreachable) || !strings.Contains(err.Error(), anchortls.ErrAnchor.Error()) {
		t.Fatalf("an anchor outside the state: %v", err)
	}
	pub, err := s.e.public("a")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := json.Marshal([]genesis.Key{genesis.KeyOf(pub)})
	if err != nil {
		t.Fatal(err)
	}
	cfg := fmt.Sprintf(`{"rpc": %q, "timeout_seconds": 2, "max_lag_seconds": 60, "poll_ms": 10, "anchor_keys": %s}`, srv.URL, keys)
	if err := os.WriteFile(filepath.Join(s.e.Config.Chain(), chainFile), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.e.follow(l); !errors.Is(err, ledger.ErrDiverged) {
		t.Fatalf("a pinned anchor was not reached: %v", err)
	}
}
