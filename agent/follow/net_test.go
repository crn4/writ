package follow

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/ledger"
)

var anchorBin string

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	dir, err := os.MkdirTemp("", "writ-anchor-bin")
	if err != nil {
		panic(err)
	}
	if anchorBin, err = anchortest.Build(dir, "../../anchor"); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func lyingProxy(t *testing.T, target string) string {
	t.Helper()
	upstream := "http" + strings.TrimPrefix(target, "tcp")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		res, err := http.Post(upstream+r.URL.Path, "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if bytes.Contains(body, []byte(`"method":"block"`)) || bytes.Contains(body, []byte(`"method":"header"`)) {
			out = bytes.Replace(out, []byte(`"time":"20`), []byte(`"time":"19`), 1)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(out)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func netLedger(t *testing.T, c *anchortest.Cluster) *ledger.Ledger {
	t.Helper()
	dir := t.TempDir()
	if err := ledger.Init(dir, &c.G); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestFollowsAnchors(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	member := anchortest.Key(t, "member")
	h := c.Submit(0, c.Grant(&member, 1))
	c.WaitHeight(0, h+2)
	var rpcs []string
	for i := range 4 {
		rpcs = append(rpcs, c.RPC(i))
	}
	expired, err := NewLight(LightConfig{ChainID: anchortest.ChainID, TrustHeight: 2, TrustHash: c.BlockHash(0, 2),
		TrustPeriod: time.Second, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute,
		Dir: t.TempDir(), RPC: rpcs[:2]})
	if err == nil {
		_, err = expired.Latest(ctx, time.Now())
		expired.Close()
	}
	if !Fatal(err) {
		t.Fatalf("a trusted header older than the trusting period: %v", err)
	}
	trust := c.Height(0)
	headers, err := NewLight(LightConfig{ChainID: anchortest.ChainID, TrustHeight: trust, TrustHash: c.BlockHash(0, trust),
		TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: 30 * time.Second, Dir: t.TempDir(), RPC: rpcs})
	if err != nil {
		t.Fatal(err)
	}
	defer headers.Close()
	source := func(addr string) Source {
		s, err := NewRPC(addr, 5*time.Second, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	liar := source(lyingProxy(t, c.RPC(0)))

	lied := netLedger(t, c)
	if err := run(t, New(lied, headers, []Source{liar}, time.Now)); !errors.Is(err, ErrBlock) || lied.Height() != 0 {
		t.Fatalf("a lying source alone: %v at %d", err, lied.Height())
	}

	l := netLedger(t, c)
	f := New(l, headers, []Source{liar, source(c.RPC(1))}, time.Now)
	deadline := time.Now().Add(60 * time.Second)
	for l.Height() < uint64(h)+1 {
		ok, err := f.Step(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("stuck at %d", l.Height())
		}
		if !ok {
			time.Sleep(200 * time.Millisecond)
		}
	}
	c.WaitHeight(0, int64(l.Height())+1)
	got := l.State().AppHash()
	if want := c.AppHash(0, int64(l.Height())+1); !bytes.Equal(got[:], want) {
		t.Fatalf("AppHash at %d differs from the anchors'", l.Height())
	}
	if _, ok := l.State().KeyByID(anchortest.Pub(&member).ID()); !ok {
		t.Fatal("the granted subject is not in the followed state")
	}
}

type osClock struct{}

func (osClock) Seconds() (uint64, error)    { return clock.Seconds() }
func (osClock) Boot() (fresh.BootID, error) { return clock.Boot() }

func TestFreshnessGate(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	var rpcs []string
	var endpoints []gate.Endpoint
	for i := range 4 {
		rpcs = append(rpcs, c.RPC(i))
		endpoints = append(endpoints, gate.NewHTTP("http"+strings.TrimPrefix(c.TN.Fresh(i), "tcp"), 2*time.Second))
	}
	headers, err := NewLight(LightConfig{ChainID: anchortest.ChainID, TrustHeight: 2, TrustHash: c.BlockHash(0, 2),
		TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: 30 * time.Second, Dir: t.TempDir(), RPC: rpcs})
	if err != nil {
		t.Fatal(err)
	}
	defer headers.Close()
	l := netLedger(t, c)
	var g *gate.Gate
	now := func() time.Time {
		if g == nil {
			return time.Now()
		}
		return g.Now()
	}
	p := fresh.Params{TTL: 8, Slack: 3}
	g, err = gate.New(gate.Config{ChainID: []byte(anchortest.ChainID), Params: p, Timeout: 2 * time.Second,
		SavePath: filepath.Join(t.TempDir(), "fresh")}, endpoints, headers.HeaderCheck(now), osClock{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	var sources []Source
	for i := range 4 {
		s, err := NewRPC(c.RPC(i), 5*time.Second, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, s)
	}
	f := New(l, headers, sources, now)
	tick := func() bool {
		for {
			ok, err := f.Step(ctx)
			if Fatal(err) {
				t.Fatal(err)
			}
			if !ok || err != nil {
				break
			}
		}
		if g.Due(l.Height()) {
			anchors, err := gate.Anchors(l.State())
			if err != nil {
				t.Fatal(err)
			}
			if _, err := g.Round(ctx, anchors, l.Height()); err != nil {
				t.Fatal(err)
			}
		}
		return g.Fresh()
	}
	deadline := time.Now().Add(40 * time.Second)
	for !tick() {
		if time.Now().After(deadline) {
			t.Fatal("never fresh")
		}
		time.Sleep(300 * time.Millisecond)
	}
	c.Kill(2)
	c.Kill(3)
	stale := time.Now()
	for tick() {
		if time.Since(stale) > time.Duration(p.TTL+2)*time.Second {
			t.Fatal("fresh past TTL without a quorum")
		}
		time.Sleep(300 * time.Millisecond)
	}
}
