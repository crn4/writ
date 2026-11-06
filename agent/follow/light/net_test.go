package light

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto"
	cmtjson "github.com/cometbft/cometbft/libs/json"
	cmtlight "github.com/cometbft/cometbft/light"
	"github.com/cometbft/cometbft/privval"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	coretypes "github.com/cometbft/cometbft/rpc/core/types"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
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
	if anchorBin, err = anchortest.Build(dir, "../../../anchor"); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type withholding struct {
	s  follow.Source
	at int64
}

func (w withholding) Blocks(ctx context.Context, from, to int64) (follow.Page, error) {
	p, err := w.s.Blocks(ctx, from, to)
	p.Blocks = slices.DeleteFunc(p.Blocks, func(d follow.Delivered) bool { return d.Header.Height == w.at })
	return p, err
}

type counting struct {
	s     follow.Source
	calls int
}

func (c *counting) Blocks(ctx context.Context, from, to int64) (follow.Page, error) {
	c.calls++
	return c.s.Blocks(ctx, from, to)
}

var ctx = context.Background()

func run(t *testing.T, f *follow.Follower) error {
	t.Helper()
	failed := 0
	for range 1000 {
		ok, err := f.Step(ctx)
		switch {
		case follow.Fatal(err):
			return err
		case err != nil && !ok:
			if failed++; failed > 4 {
				return err
			}
		case err == nil && !ok:
			return nil
		default:
			failed = 0
		}
	}
	t.Fatal("the follower never settles")
	return nil
}

func blocksSource(t *testing.T, c *anchortest.Cluster, url string) follow.Source {
	t.Helper()
	s, err := follow.NewHTTPBlocks(url, &http.Client{Transport: &http.Transport{TLSClientConfig: c.TLS()}}, 5*time.Second, 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	return s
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
		rpcs = append(rpcs, c.URL(i))
	}
	expired, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: 2, TrustHash: c.BlockHash(0, 2),
		TrustPeriod: time.Second, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute, WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute,
		Dir: t.TempDir(), RPC: rpcs[:2], TLS: c.TLS()})
	if err == nil {
		_, err = expired.Latest(ctx, time.Now())
		expired.Close()
	}
	if !follow.Fatal(err) {
		t.Fatalf("a trusted header older than the trusting period: %v", err)
	}
	trust := c.Height(0)
	headers, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: trust, TrustHash: c.BlockHash(0, trust),
		TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: 30 * time.Second, WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute, Dir: t.TempDir(), RPC: rpcs, TLS: c.TLS()})
	if err != nil {
		t.Fatal(err)
	}
	defer headers.Close()
	liar := withholding{blocksSource(t, c, c.URL(0)), h}

	lied := netLedger(t, c)
	if err := run(t, follow.New(lied, headers, []follow.Source{liar}, time.Now, time.Hour)); !errors.Is(err, follow.ErrDiverged) || lied.Height() >= uint64(h) {
		t.Fatalf("a withholding source alone: %v at %d", err, lied.Height())
	}

	var l *ledger.Ledger
	var f *follow.Follower
	for range 30 {
		l = netLedger(t, c)
		counted := &counting{s: liar}
		f = follow.New(l, headers, []follow.Source{counted, blocksSource(t, c, c.URL(1))}, time.Now, time.Hour)
		if _, err := f.Step(ctx); err != nil && follow.Fatal(err) {
			t.Fatal(err)
		}
		if counted.calls > 0 {
			break
		}
	}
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
		rpcs = append(rpcs, c.URL(i))
		endpoints = append(endpoints, gate.NewHTTP(c.URL(i), &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: c.TLS()}}))
	}
	headers, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: 2, TrustHash: c.BlockHash(0, 2),
		TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: 30 * time.Second, WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute, Dir: t.TempDir(), RPC: rpcs, TLS: c.TLS()})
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
	var sources []follow.Source
	for i := range 4 {
		sources = append(sources, blocksSource(t, c, c.URL(i)))
	}
	f := follow.New(l, headers, sources, now, time.Hour)
	g, err = gate.New(gate.Config{ChainID: []byte(anchortest.ChainID), Params: p, Timeout: 2 * time.Second,
		SavePath: filepath.Join(t.TempDir(), "fresh")}, endpoints, headers.HeaderCheck(now, f.Settle), osClock{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	tick := func() bool {
		for {
			ok, err := f.Step(ctx)
			if follow.Fatal(err) {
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
			if _, err := g.Round(ctx, anchors, l.Height); err != nil {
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

var tooHighHeight = regexp.MustCompile(`"latest_block_height":"\d+"`)

func holdingProxy(t *testing.T, target string, frozen, reported int64) string {
	t.Helper()
	upstream := "http" + strings.TrimPrefix(target, "tcp")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params map[string]any  `json:"params"`
		}
		w.Header().Set("Content-Type", "application/json")
		if json.Unmarshal(body, &req) == nil && (req.Method == "commit" || req.Method == "validators") {
			h, _ := req.Params["height"].(string)
			asked, _ := strconv.ParseInt(h, 10, 64)
			if asked > frozen {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32603,"message":"Internal error","data":"height %d must be less than or equal to the current blockchain height %d"}}`,
					req.ID, asked, frozen)
				return
			}
			if asked == 0 {
				req.Params["height"] = strconv.FormatInt(frozen, 10)
				body, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "method": req.Method, "params": req.Params})
			}
		}
		res, err := http.Post(upstream+r.URL.Path, "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if req.Method == "status" {
			out = tooHighHeight.ReplaceAll(out, []byte(fmt.Sprintf(`"latest_block_height":"%d"`, reported)))
		}
		w.Write(out)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func statuslessProxy(t *testing.T, target string) string {
	t.Helper()
	upstream := "http" + strings.TrimPrefix(target, "tcp")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"method":"status"`)) {
			http.Error(w, "no status", http.StatusInternalServerError)
			return
		}
		res, err := http.Post(upstream+r.URL.Path, "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.Write(out)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func slowProxy(t *testing.T, target string, delay time.Duration) string {
	t.Helper()
	upstream := "http" + strings.TrimPrefix(target, "tcp")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		res, err := http.Post(upstream+r.URL.Path, "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		w.Write(out)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func TestFollowsPastAHoldingAnchor(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 4)
	frozen := c.Height(0)
	rpcs := []string{holdingProxy(t, c.RPC(0), frozen, frozen), slowProxy(t, c.RPC(1), 3*time.Second), c.URL(2), c.URL(3)}
	headers, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: frozen, TrustHash: c.BlockHash(0, frozen),
		TrustPeriod: time.Hour, ClockDrift: 30 * time.Second, BlockLag: 10 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute,
		WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute, Dir: t.TempDir(), RPC: rpcs, TLS: c.TLS()})
	if err != nil {
		t.Fatal(err)
	}
	defer headers.Close()
	sources := []follow.Source{blocksSource(t, c, c.URL(2)), blocksSource(t, c, c.URL(3))}
	follow := func(headers *Light, d, limit time.Duration) (time.Duration, int, int64) {
		l := netLedger(t, c)
		f := follow.New(l, headers, sources, time.Now, time.Hour)
		end := time.Now().Add(d)
		var worst time.Duration
		slow := 0
		for time.Now().Before(end) {
			start := time.Now()
			ok, err := f.Step(ctx)
			took := time.Since(start)
			if took > limit {
				t.Fatalf("a step took %v", took)
			}
			worst = max(worst, took)
			if took > time.Second {
				slow++
			}
			if follow.Fatal(err) {
				t.Fatal(err)
			}
			if !ok || err != nil {
				time.Sleep(100 * time.Millisecond)
			}
		}
		for range 5 {
			before := min(c.Height(2), c.Height(3))
			for range 20 {
				start := time.Now()
				ok, err := f.Step(ctx)
				if took := time.Since(start); took > limit {
					t.Fatalf("a step took %v", took)
				}
				if !ok && err == nil {
					break
				}
			}
			if h, _, err := headers.Trusted(); err != nil || int64(h) < before {
				t.Fatalf("caught up to %d while honest anchors were at %d: %v", h, before, err)
			}
		}
		lag := c.Height(2) - int64(l.Height())
		t.Logf("worst step %v, %d steps over 1s, %d blocks behind at %d", worst, slow, lag, l.Height())
		return worst, slow, lag
	}
	worst, slow, lag := follow(headers, 25*time.Second, 3*time.Second)
	if worst > 3*time.Second {
		t.Fatalf("a step took %v with one holding and one slow anchor", worst)
	}
	if slow > 4 {
		t.Fatalf("%d steps over 1s: the slow anchor is not set aside", slow)
	}
	if lag > 2 {
		t.Fatalf("the follower is %d blocks behind", lag)
	}

	frozen = c.Height(0)
	inflated, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: frozen, TrustHash: c.BlockHash(0, frozen),
		TrustPeriod: time.Hour, ClockDrift: 30 * time.Second, BlockLag: 10 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute,
		WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute, Dir: t.TempDir(),
		RPC: []string{holdingProxy(t, c.RPC(0), frozen, frozen+1000), c.URL(1), c.URL(2), c.URL(3)}, TLS: c.TLS()})
	if err != nil {
		t.Fatal(err)
	}
	defer inflated.Close()
	worst, slow, lag = follow(inflated, 15*time.Second, 1500*time.Millisecond)
	if worst > 1500*time.Millisecond || slow > 2 || lag > 2 {
		t.Fatalf("an anchor inflating its head: worst step %v, %d slow steps, %d blocks behind", worst, slow, lag)
	}

	frozen = c.Height(0)
	blind, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: frozen, TrustHash: c.BlockHash(0, frozen),
		TrustPeriod: time.Hour, ClockDrift: 30 * time.Second, BlockLag: 10 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute,
		WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute, Dir: t.TempDir(),
		RPC: []string{statuslessProxy(t, c.RPC(2)), statuslessProxy(t, c.RPC(3))}, TLS: c.TLS()})
	if err != nil {
		t.Fatal(err)
	}
	defer blind.Close()
	if _, err := blind.Latest(ctx, time.Now()); !errors.Is(err, ErrNoHeads) {
		t.Fatalf("no anchor told its head: %v", err)
	}
}

var proposerPriority = regexp.MustCompile(`"proposer_priority":"-?\d+"`)

func forgingProxy(t *testing.T, target string, at int64, priorities bool, signers []crypto.PrivKey) string {
	t.Helper()
	upstream := "http" + strings.TrimPrefix(target, "tcp")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		json.Unmarshal(body, &req)
		h, _ := req.Params["height"].(string)
		asked, _ := strconv.ParseInt(h, 10, 64)
		res, err := http.Post(upstream+r.URL.Path, "application/json", bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		switch {
		case asked != at:
		case priorities && req.Method == "validators":
			first := true
			out = proposerPriority.ReplaceAllFunc(out, func(b []byte) []byte {
				if !first {
					return b
				}
				first = false
				return []byte(`"proposer_priority":"7777"`)
			})
		case !priorities && req.Method == "commit":
			out = forgeCommit(t, out, signers)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(out)
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func forgeCommit(t *testing.T, out []byte, signers []crypto.PrivKey) []byte {
	var res struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(out, &res); err != nil || len(res.Result) == 0 {
		t.Logf("passed on unforged: %s", out)
		return out
	}
	var rc coretypes.ResultCommit
	if err := cmtjson.Unmarshal(res.Result, &rc); err != nil {
		t.Error(err)
		return out
	}
	rc.Header.AppHash = bytes.Repeat([]byte{7}, 32)
	rc.Commit.BlockID.Hash = rc.Header.Hash()
	if len(signers) > 0 {
		resign(t, rc.Commit, signers)
	}
	forged, err := cmtjson.Marshal(rc)
	if err != nil {
		t.Error(err)
		return out
	}
	res.Result = forged
	out, _ = json.Marshal(res)
	return out
}

func TestWitnessDisagreementIsSetAside(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 4)
	trust := c.Height(0)
	for i := range 4 {
		c.WaitHeight(i, trust)
	}
	for _, tc := range []struct {
		name       string
		at         int
		priorities bool
		aside      bool
	}{
		{"another header from a witness", 1, false, true},
		{"another header from the first anchor", 0, false, true},
		{"other proposer priorities", 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rpcs := []string{c.URL(0), c.URL(1), c.URL(2), c.URL(3)}
			rpcs[tc.at] = forgingProxy(t, c.RPC(tc.at), trust, tc.priorities, nil)
			headers, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: trust, TrustHash: c.BlockHash(0, trust),
				TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute,
				WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute,
				Dir: t.TempDir(), RPC: rpcs, TLS: c.TLS()})
			if err != nil {
				t.Fatalf("a witness that disagrees on the trusted block without the set's signatures: %v", err)
			}
			defer headers.Close()
			if headers.pool.out(tc.at) != tc.aside {
				t.Fatalf("the forging anchor set aside: %v", headers.pool.out(tc.at))
			}
			c.WaitHeight(0, c.Height(0)+2)
			if lb, err := headers.Latest(ctx, time.Now()); err != nil || lb.Height <= trust {
				t.Fatalf("after the start: %v %v", lb, err)
			}
		})
	}
}

func TestLightStartRTTs(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	const delay = 50 * time.Millisecond
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	var rpcs []string
	for i := range 4 {
		rpcs = append(rpcs, slowProxy(t, c.RPC(i), delay))
	}
	c.WaitHeight(0, 20)
	dir := t.TempDir()
	open := func() (*Light, time.Duration) {
		start := time.Now()
		headers, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: 2, TrustHash: c.BlockHash(0, 2),
			TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute,
			WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute,
			Dir: dir, RPC: rpcs, TLS: c.TLS()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := headers.Latest(ctx, time.Now()); err != nil {
			t.Fatal(err)
		}
		return headers, time.Since(start)
	}
	for _, tc := range []struct {
		start string
		most  int
	}{
		{"cold", 14},
		{"warm", 8},
	} {
		c.WaitHeight(0, c.Height(0)+1)
		headers, d := open()
		headers.Close()
		t.Logf("%s: %v, %.1f round trips of %v", tc.start, d, float64(d)/float64(delay), delay)
		if d > time.Duration(tc.most)*delay {
			t.Errorf("%s start took %v", tc.start, d)
		}
	}
}

func TestLightRecoversWhenAnchorsReturn(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 4)
	var rpcs []string
	for i := range 4 {
		rpcs = append(rpcs, c.URL(i))
	}
	headers, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: 2, TrustHash: c.BlockHash(0, 2),
		TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute,
		WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute,
		Dir: t.TempDir(), RPC: rpcs, TLS: c.TLS()})
	if err != nil {
		t.Fatal(err)
	}
	defer headers.Close()
	if _, err := headers.Latest(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	before := c.Height(0)
	for i := range 4 {
		c.Kill(i)
	}
	for end := time.Now().Add(45 * time.Second); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		headers.Latest(ctx, time.Now())
	}
	for i := range 4 {
		c.Start(i)
	}
	back := time.Now()
	for {
		lb, err := headers.Latest(ctx, time.Now())
		if err == nil && lb.Height > before+2 {
			t.Logf("past %d at %d in %v after the anchors came back", before, lb.Height, time.Since(back))
			return
		}
		if time.Since(back) > 30*time.Second {
			t.Fatalf("still at %v after the anchors came back: %v", lb, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func TestBenchedAnchorRevived(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 4)
	var rpcs []string
	for i := range 4 {
		rpcs = append(rpcs, c.URL(i))
	}
	headers, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: 2, TrustHash: c.BlockHash(0, 2),
		TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute,
		WitnessWait: 300 * time.Millisecond, Slow: 1900 * time.Millisecond, WitnessTimeout: 2 * time.Second, Bench: 4 * time.Second, BenchMax: 5 * time.Minute,
		Dir: t.TempDir(), RPC: rpcs, TLS: c.TLS()})
	if err != nil {
		t.Fatal(err)
	}
	defer headers.Close()
	if _, err := headers.Latest(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	const down = 3
	c.Kill(down)
	aside := func() time.Duration {
		return time.Duration(headers.pool.st[down].until.Load() - headers.pool.now())
	}
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && aside() < 12*time.Second; time.Sleep(300 * time.Millisecond) {
		headers.Latest(ctx, time.Now())
	}
	if aside() < 12*time.Second {
		t.Fatalf("the stopped anchor is set aside for only %v more", aside())
	}
	c.Start(down)
	back := time.Now()
	for headers.pool.out(down) {
		if time.Since(back) > 10*time.Second {
			t.Fatalf("not taken back %v after it returned, %v still aside", time.Since(back), aside())
		}
		headers.Latest(ctx, time.Now())
		time.Sleep(300 * time.Millisecond)
	}
	t.Logf("taken back in %v", time.Since(back))
}

const forkSigners = 2

func resign(t *testing.T, commit *types.Commit, signers []crypto.PrivKey) {
	signed := 0
	for i := range commit.Signatures {
		cs := &commit.Signatures[i]
		var key crypto.PrivKey
		for _, k := range signers {
			if signed < forkSigners && bytes.Equal(k.PubKey().Address(), cs.ValidatorAddress) {
				key = k
			}
		}
		if key == nil {
			*cs = types.NewCommitSigAbsent()
			continue
		}
		v := &types.Vote{Type: cmtproto.PrecommitType, Height: commit.Height, Round: commit.Round, BlockID: commit.BlockID, Timestamp: cs.Timestamp,
			ValidatorAddress: cs.ValidatorAddress, ValidatorIndex: int32(i)}
		sig, err := key.Sign(types.VoteSignBytes(anchortest.ChainID, v.ToProto()))
		if err != nil {
			t.Error(err)
			return
		}
		cs.Signature, cs.BlockIDFlag = sig, types.BlockIDFlagCommit
		signed++
	}
	if signed != forkSigners {
		t.Errorf("%d of the anchors signed the forged header", signed)
	}
}

func anchorKeys(t *testing.T, c *anchortest.Cluster, n int) []crypto.PrivKey {
	var out []crypto.PrivKey
	for i := range n {
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(c.TN.Home(i))
		out = append(out, privval.LoadFilePVEmptyState(cfg.PrivValidatorKeyFile(), filepath.Join(t.TempDir(), "state.json")).Key.PrivKey)
	}
	return out
}

func TestForkAtTheTrustedHeightStops(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 4)
	trust := c.Height(0)
	for i := range 4 {
		c.WaitHeight(i, trust)
	}
	rpcs := []string{c.URL(0), forgingProxy(t, c.RPC(1), trust, false, anchorKeys(t, c, 4)), c.URL(2), c.URL(3)}
	headers, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: trust, TrustHash: c.BlockHash(0, trust),
		TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: time.Minute,
		WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute,
		Dir: t.TempDir(), RPC: rpcs, TLS: c.TLS()})
	if err == nil {
		headers.Close()
	}
	if !follow.Fatal(err) || !errors.Is(err, cmtlight.ErrLightClientAttack) {
		t.Fatalf("another header at the trusted height signed by half of the anchors: %v", err)
	}
}

func TestOneAnchor(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 1)
	c.WaitHeight(0, 3)
	headers, err := New(Config{ChainID: anchortest.ChainID, TrustHeight: 2, TrustHash: c.BlockHash(0, 2),
		TrustPeriod: time.Hour, ClockDrift: 10 * time.Second, BlockLag: 2 * time.Second, Timeout: 5 * time.Second, MaxAnswer: 64 << 20, Stall: 30 * time.Second, WitnessWait: 300 * time.Millisecond, Slow: time.Second, WitnessTimeout: 2 * time.Second, Bench: 10 * time.Second, BenchMax: 5 * time.Minute, Dir: t.TempDir(), RPC: []string{c.URL(0)}, TLS: c.TLS()})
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
	ttl := time.Duration(p.TTL) * time.Second
	f := follow.New(l, headers, []follow.Source{blocksSource(t, c, c.URL(0))}, now, time.Hour)
	endpoint := gate.NewHTTP(c.URL(0), &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: c.TLS()}})
	g, err = gate.New(gate.Config{ChainID: []byte(anchortest.ChainID), Params: p, Timeout: 2 * time.Second,
		SavePath: filepath.Join(t.TempDir(), "fresh")}, []gate.Endpoint{endpoint}, headers.HeaderCheck(now, f.Settle), osClock{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	tick := func() bool {
		for {
			ok, err := f.Step(ctx)
			if follow.Fatal(err) {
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
			if _, err := g.Round(ctx, anchors, l.Height); err != nil {
				t.Fatal(err)
			}
		}
		return g.Fresh()
	}
	until := func(limit time.Duration, what string, ok func() bool) {
		t.Helper()
		for start := time.Now(); !ok(); time.Sleep(300 * time.Millisecond) {
			if time.Since(start) > limit {
				t.Fatalf("%s: not within %v", what, limit)
			}
		}
	}
	until(40*time.Second, "fresh with one anchor", tick)
	if h, hash, err := headers.Trusted(); err != nil || h < 2 || bytes.Equal(hash[:], make([]byte, 32)) {
		t.Fatalf("trusted head %d %x %v", h, hash, err)
	}

	member := anchortest.Key(t, "member")
	id := anchortest.Pub(&member).ID()
	c.Submit(0, c.Grant(&member, 1))
	until(ttl, "the Grant", func() bool { _, ok := l.State().KeyByID(id); return tick() && ok })
	revoke := op.Op{Counter: 2, Kind: op.KindRevokeSubject}
	revoke.Body.RevokeSubject = op.RevokeSubject{Subject: id}
	c.Submit(0, c.Sign(&revoke, true))
	until(ttl, "the revocation", func() bool {
		k, ok := l.State().KeyByID(id)
		return tick() && ok && l.State().Key(k).RevokedAt != 0
	})
	got := l.State().AppHash()
	c.WaitHeight(0, int64(l.Height())+1)
	if want := c.AppHash(0, int64(l.Height())+1); !bytes.Equal(got[:], want) {
		t.Fatalf("AppHash at %d differs from the anchor's", l.Height())
	}

	c.Kill(0)
	stale := time.Now()
	for tick() {
		if time.Since(stale) > ttl+time.Second {
			t.Fatal("fresh past TTL without its anchor")
		}
		time.Sleep(300 * time.Millisecond)
	}
}
