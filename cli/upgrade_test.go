package cli

import (
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func (s *shell) devToRules(v uint64) *ledger.Ledger {
	s.t.Helper()
	l, err := ledger.OpenTracked(s.e.Config.Dev(), fold.Ed25519P256{})
	if err != nil {
		s.t.Fatal(err)
	}
	for cur := l.State().Version(l.Time()); cur < v; cur = l.State().Version(l.Time()) {
		up := op.Op{NotAfter: l.Time() + params.Day, Kind: op.KindUpgrade, Body: op.Body{Upgrade: op.Upgrade{Version: cur + 1, At: l.Time() + 20}}}
		for _, txs := range [][][]byte{{rootEnvelope(s.t, s, l, &up)}, nil} {
			errs, err := l.Block(txs, l.Time()+15)
			if err != nil || len(errs) > 0 && errs[0] != nil {
				s.t.Fatalf("Upgrade to rules %d: %v %v", cur+1, err, errs)
			}
		}
	}
	return l
}

func TestOpUpgradeRefuses(t *testing.T) {
	s := newShell(t)
	s.devToRules(fold.Rules)
	next := fold.Rules + 1
	for _, c := range []struct {
		name string
		cmd  string
		want string
	}{
		{"T within a day", fmt.Sprintf("op upgrade -as root -version %d -at 23h", next), "1 to 29 days"},
		{"T beyond 29 days", fmt.Sprintf("op upgrade -as root -version %d -at 30d", next), "1 to 29 days"},
		{"a version skipped", fmt.Sprintf("op upgrade -as root -version %d -at 2d", next+1), fmt.Sprintf("the next is %d", next)},
		{"rules this writ does not implement", fmt.Sprintf("op upgrade -as root -version %d -at 2d", next), fmt.Sprintf("implements rules up to %d", fold.Rules)},
	} {
		out, err := s.exec(c.cmd)
		if !errors.Is(err, ErrValue) || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v\n%s", c.name, err, out)
		}
	}
	if out := s.run("queue"); strings.Contains(out, "upgrade") {
		t.Fatalf("a refused upgrade was queued:\n%s", out)
	}
}

func TestUpgradeGateCountsAnchorsByKey(t *testing.T) {
	info := func(version string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/abci_info" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"result":{"response":{"version":%q,"app_version":"0"}}}`, version)
		})
	}
	for _, c := range []struct {
		name     string
		versions []string
		as       []int
		ok       bool
	}{
		{"every anchor implements the rules", []string{"writ-anchor/1 rules 1", "writ-anchor/1 rules 2"}, []int{0, 1}, true},
		{"an anchor on older rules", []string{"writ-anchor/1 rules 1", "writ-anchor/1 rules 0"}, []int{0, 1}, false},
		{"an anchor before rules versions", []string{"writ-anchor/1 rules 1", "writ-anchor/1"}, []int{0, 1}, false},
		{"one anchor under two addresses", []string{"writ-anchor/1 rules 1", "writ-anchor/1 rules 1"}, []int{0, 0}, false},
		{"an anchor without abci_info", []string{"writ-anchor/1 rules 1", ""}, []int{0, 1}, false},
	} {
		s := newShell(t, "a0", "a1")
		if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
			t.Fatal(err)
		}
		s.run(fmt.Sprintf("dev init -root root-key -anchor a0,a1 -time %d", genesisTime))
		p := newPulser(t, s, []string{"a0", "a1"})
		var urls []string
		for i, v := range c.versions {
			h := info(v)
			if v == "" {
				h = http.NotFoundHandler()
			}
			urls = append(urls, p.start(c.as[i], h))
		}
		rpc, err := json.Marshal(urls)
		if err != nil {
			t.Fatal(err)
		}
		s.asChain(t, fmt.Sprintf(`{"rpc": %s, "trust_period_seconds": 600, "timeout_seconds": 2, "max_lag_seconds": 60, "poll_ms": 10, "anchor_timeout_ms": 700}`, rpc))
		if err := s.e.anchorsImplement(s.ledger(), 1); (err == nil) != c.ok {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

func TestOpUpgradeChecksTheChainAndTheAnchors(t *testing.T) {
	s := newShell(t)
	s.e.Implements = 2
	if out, err := s.exec("op upgrade -as root -version 1 -at 2d"); !errors.Is(err, errNoFollower) {
		t.Fatalf("an upgrade without asking the anchors: %v\n%s", err, out)
	}
	l := s.ledger()
	root, err := s.e.private("root-key")
	if err != nil {
		t.Fatal(err)
	}
	o := op.Op{ChainID: []byte(l.State().ChainID()), Counter: 1, NotAfter: l.Time() + params.Day, Kind: op.KindUpgrade}
	o.Body.Upgrade = op.Upgrade{Version: 1, At: l.Time() + 3*params.Day}
	lim := l.State().Params().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SignRoot(&root, 0, 1, rand.Reader); err != nil {
		t.Fatal(err)
	}
	tx, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if errs, err := l.Block([][]byte{tx}, l.Time()+1); err != nil || errs[0] != nil {
		t.Fatalf("the Upgrade: %v %v", err, errs)
	}
	for _, c := range []struct {
		cmd, want string
	}{
		{"op upgrade -as root -version 1 -at 2d", "pending"},
		{"op upgrade -as root -version 2 -at 2d", "pending"},
	} {
		if out, err := s.exec(c.cmd); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v\n%s", c.cmd, err, out)
		}
	}
}

func twoAnchorShell(t *testing.T) (*shell, *pulser) {
	s := newShell(t, "a0", "a1")
	if err := os.RemoveAll(s.e.Config.Dev()); err != nil {
		t.Fatal(err)
	}
	s.run(fmt.Sprintf("dev init -root root-key -anchor a0,a1 -time %d", genesisTime))
	return s, newPulser(t, s, []string{"a0", "a1"})
}

func abciInfo(version string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/abci_info" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"result":{"response":{"version":%q,"app_version":"0"}}}`, version)
	})
}

func (s *shell) rpcChain(t *testing.T, urls ...string) {
	rpc, err := json.Marshal(urls)
	if err != nil {
		t.Fatal(err)
	}
	s.asChain(t, fmt.Sprintf(`{"rpc": %s, "trust_period_seconds": 600, "timeout_seconds": 2, "max_lag_seconds": 60, "poll_ms": 10, "anchor_timeout_ms": 700}`, rpc))
}

func TestUpgradeGateRefusesAForgedBinding(t *testing.T) {
	s, p := twoAnchorShell(t)
	real0 := p.start(0, abciInfo("writ-anchor/1 rules 1"))
	srv := httptest.NewUnstartedServer(abciInfo("writ-anchor/1 rules 1"))
	cert, err := anchortls.New(&p.keys[0], p.ids[1].Anchor, p.chain, time.Now(), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	s.rpcChain(t, real0, srv.URL)
	if err := s.e.anchorsImplement(s.ledger(), 1); err == nil {
		t.Fatal("a binding naming a1 but signed by a0's key counted a1")
	}
}

func TestOpUpgradeQueuesTheSwitchAndSubmitChecksAgain(t *testing.T) {
	s, p := twoAnchorShell(t)
	version := []string{"writ-anchor/1 rules 1", "writ-anchor/1 rules 1"}
	var mu sync.Mutex
	serve := func(i int) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			v := version[i]
			mu.Unlock()
			abciInfo(v).ServeHTTP(w, r)
		})
	}
	s.rpcChain(t, p.start(0, serve(0)), p.start(1, serve(1)))
	out, err := s.exec("op upgrade -as root -version 1 -at 2d")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "queued") || !strings.Contains(out, fmt.Sprintf("(@%d)", genesisTime+2*params.Day)) || !strings.Contains(out, "rules version 1 from") {
		t.Fatalf("the queued switch:\n%s", out)
	}
	m := queued.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no draft:\n%s", out)
	}
	s.run("sign " + m[1] + " -key root-key")
	mu.Lock()
	version[1] = "writ-anchor/1 rules 0"
	mu.Unlock()
	out, _ = s.exec("chain submit")
	if !strings.Contains(out, "not sent") || !strings.Contains(out, "rules up to 0") {
		t.Fatalf("submitting while an anchor runs older rules:\n%s", out)
	}
	if q := s.run("queue"); !strings.Contains(q, "upgrade") {
		t.Fatalf("the refused Upgrade left the queue:\n%s", q)
	}
}

func TestSubmitHoldsAnUpgradeDueWithinADay(t *testing.T) {
	s, p := twoAnchorShell(t)
	s.rpcChain(t, p.start(0, abciInfo("writ-anchor/1 rules 1")), p.start(1, abciInfo("writ-anchor/1 rules 1")))
	out := s.run("op upgrade -as root -version 1 -at 25h")
	m := queued.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no draft:\n%s", out)
	}
	s.run("sign " + m[1] + " -key root-key")
	now := s.e.Now
	s.e.Now = func() uint64 { return now() + 2*3600 }
	out, _ = s.exec("chain submit")
	if !strings.Contains(out, "not sent") || !strings.Contains(out, "less than a day") {
		t.Fatalf("an Upgrade due within a day was sent:\n%s", out)
	}
}
