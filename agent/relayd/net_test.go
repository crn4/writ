package relayd

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/testwall"
	"github.com/crn4/writ/internal/tmpbin"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/sig"
)

var anchorBin string

func TestMain(m *testing.M) {
	flag.Parse()
	if testing.Short() {
		os.Exit(m.Run())
	}
	dir, err := tmpbin.Dir()
	if err != nil {
		panic(err)
	}
	if anchorBin = os.Getenv("WRIT_ANCHOR_BIN"); anchorBin == "" {
		if anchorBin, err = anchortest.Build(dir); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type udpNode struct {
	k    sig.PrivateKey
	c    *net.UDPConn
	addr netip.AddrPort
}

func newUDPNode(t *testing.T) *udpNode {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &udpNode{k: must(sig.GenerateKey(sig.Ed25519, rand.Reader)), c: c, addr: c.LocalAddr().(*net.UDPAddr).AddrPort()}
}

func (n *udpNode) ask(t *testing.T, to netip.AddrPort, m []byte) []byte {
	t.Helper()
	if _, err := n.c.WriteToUDPAddrPort(m, to); err != nil {
		t.Fatal(err)
	}
	n.c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 2048)
	k, _, err := n.c.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil
	}
	return buf[:k]
}

func (n *udpNode) register(t *testing.T, to netip.AddrPort) bool {
	t.Helper()
	ch, ok := relay.ParseChallenge(n.ask(t, to, relay.AppendHello(nil)))
	if !ok {
		return false
	}
	reg := relay.Register{Node: pub(&n.k), Nonce: ch}
	if err := reg.Sign(&n.k, []byte(anchortest.ChainID), rand.Reader); err != nil {
		t.Fatal(err)
	}
	_, ok = relay.ParseAck(n.ask(t, to, reg.Append(nil)))
	return ok
}

func (n *udpNode) relays(t *testing.T, to netip.AddrPort, dst *udpNode) bool {
	t.Helper()
	id := pub(&dst.k).ID()
	m := append(relay.AppendHeader(nil, &id), wg(64)...)
	if _, err := n.c.WriteToUDPAddrPort(m, to); err != nil {
		t.Fatal(err)
	}
	dst.c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 2048)
	k, _, err := dst.c.ReadFromUDPAddrPort(buf)
	if err != nil {
		return false
	}
	got, _, ok := relay.ParseData(buf[:k], 1500)
	return ok && *got == pub(&n.k).ID()
}

func within(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for start := time.Now(); !ok(); time.Sleep(200 * time.Millisecond) {
		if time.Since(start) > limit {
			t.Fatalf("%s: not within %v", what, limit)
		}
	}
}

func TestRelayFollowsTheChain(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	admin := anchortest.Key(t, "admin")
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&admin), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &admin))

	gb, err := genesis.Marshal(&c.G)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultRelay()
	cfg.Dir, cfg.Genesis = t.TempDir(), gen
	for i := range 4 {
		cfg.Anchors = append(cfg.Anchors, config.Anchor{URL: c.URL(i)})
	}
	cfg.Light.TrustHeight, cfg.Light.TrustHash = 2, hex.EncodeToString(c.BlockHash(0, 2))
	cfg.Light.ClockDrift = config.Duration(60 * time.Second)
	cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(12*time.Second), config.Duration(2*time.Second)
	cfg.Freshness.Lag = config.Duration(8 * time.Second)
	cfg.Light.ClockDrift = config.Duration(60 * time.Second)
	cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
	cfg.Relay.Listen = "127.0.0.1:0"
	r, err := Open(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	at := r.Addr().(*net.UDPAddr).AddrPort()

	cli, srv := newUDPNode(t), newUDPNode(t)
	if cli.register(t, at) {
		t.Fatal("registered before the nodes were enrolled")
	}
	counter, last := uint64(0), int64(0)
	issue := func(kind op.Kind, body func(*op.Body), extra ...*sig.PrivateKey) op.FactRef {
		counter++
		o := op.Op{Author: anchortest.Pub(&admin).ID(), HasEra: true, Era: op.EraRef{Counter: 1}, Counter: counter, Kind: kind}
		body(&o.Body)
		last = c.Submit(0, c.Sign(&o, false, append([]*sig.PrivateKey{&admin}, extra...)...))
		return op.FactRef{Author: o.Author, Counter: counter}
	}
	for i, n := range []struct {
		name string
		k    *sig.PrivateKey
	}{{"cli", &cli.k}, {"srv", &srv.k}} {
		issue(op.KindEnroll, func(b *op.Body) {
			b.Enroll = op.Enroll{Node: pub(n.k), WireGuard: [32]byte{byte(i + 1)}, Owner: op.Owner{Area: path("t1")}, Name: []byte(n.name),
				Tags: must(op.NewPaths(path("t1", n.name)))}
		}, n.k)
	}
	allow := issue(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoUDP, Low: 1, High: 65535})), Prefixes: must(op.NewPrefixes())}}
	})
	within(t, 60*time.Second, "relay up", r.Up)
	within(t, 30*time.Second, "the relay applies the Allow", func() bool { return r.d.Status().Height >= uint64(last) })
	within(t, 30*time.Second, "registration", func() bool { return cli.register(t, at) && srv.register(t, at) })
	if !cli.relays(t, at, srv) || !srv.relays(t, at, cli) {
		t.Fatal("a linked pair is not relayed")
	}
	issue(op.KindRetract, func(b *op.Body) { b.Retract = op.Retract{Facts: must(op.NewFactRefs(allow))} })
	within(t, 30*time.Second, "relaying stops after the Allow is retracted", func() bool { return !cli.relays(t, at, srv) })
	for i := range 4 {
		c.Kill(i)
	}
	within(t, 30*time.Second, "a stale relay goes down", func() bool { return !r.Up() })
	if cli.register(t, at) {
		t.Fatal("a stale relay registered a node")
	}
}

type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) Enabled(context.Context, slog.Level) bool { return true }
func (l *logLines) Handle(_ context.Context, r slog.Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	line := r.Message
	r.Attrs(func(a slog.Attr) bool {
		line += " " + a.String()
		return true
	})
	l.lines = append(l.lines, line)
	return nil
}
func (l *logLines) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logLines) WithGroup(string) slog.Handler      { return l }
func (l *logLines) has(msg string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.lines, func(s string) bool { return strings.HasPrefix(s, msg) })
}

func openStepping(t *testing.T, cfg config.Relay, log *logLines) *Relay {
	t.Helper()
	w := &testwall.Stepping{}
	r, err := open(context.Background(), cfg, slog.New(log), w.Now)
	if err != nil {
		t.Fatal(err)
	}
	w.Step(time.Duration(cfg.Light.StrandedPauseMax))
	return r
}

func TestRelayStartsFromASnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	root := anchortest.Key(t, "root")
	now := uint64(time.Now().Unix())
	g := genesis.Genesis{ChainID: anchortest.ChainID, Time: now, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(anchortest.Pub(&root))}}
	tn := anchor.Testnet{Dir: t.TempDir(), Anchors: 1, Host: "127.0.0.1", BasePort: anchortest.FreeBase(t, 1), CommitMS: 300, Renewal: 1, Snapshots: 1, Keep: 64, SourceConns: 64}
	if err := tn.Generate(&g); err != nil {
		t.Fatal(err)
	}
	c := anchortest.Attach(t, anchorBin, tn, g)
	c.Root, c.Time = root, now
	c.Start(0)
	c.WaitHeight(0, 3)
	for i := range 3 {
		k := anchortest.Key(t, fmt.Sprintf("admin %d", i))
		c.Submit(0, c.Grant(&k, uint64(i+1)))
	}
	c.WaitHeight(0, c.Height(0)+4)
	top := c.Height(0) - 1
	gb, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	start := func(snapshot, partial bool) (string, *logLines) {
		cfg := config.DefaultRelay()
		cfg.Dir, cfg.Genesis = t.TempDir(), gen
		if partial {
			if err := os.MkdirAll(filepath.Join(cfg.Dir, "ledger"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if err := follow.SaveSaved(filepath.Join(cfg.Dir, "head"), follow.Saved{Root: follow.Trust{Height: 1, Hash: [32]byte{1}}}); err != nil {
			t.Fatal(err)
		}
		cfg.Anchors = []config.Anchor{{URL: c.URL(0)}}
		cfg.Light.TrustHeight, cfg.Light.TrustHash = top, hex.EncodeToString(c.BlockHash(0, top))
		cfg.Light.ClockDrift, cfg.Light.Snapshot = config.Duration(60*time.Second), snapshot
		cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(12*time.Second), config.Duration(2*time.Second)
		cfg.Freshness.Lag = config.Duration(8 * time.Second)
		cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
		cfg.Relay.Listen = "127.0.0.1:0"
		log := &logLines{}
		r, err := Open(context.Background(), cfg, slog.New(log))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		within(t, 60*time.Second, "relay up", r.Up)
		cancel()
		<-done
		stopped, stop := context.WithCancel(context.Background())
		stop()
		if _, err := Open(stopped, cfg, slog.New(slog.DiscardHandler)); !errors.Is(err, context.Canceled) {
			t.Fatalf("a relay started with a stopped context: %v", err)
		}
		return cfg.Dir, log
	}
	snapDir, snapLog := start(true, false)
	if !snapLog.has("started from a snapshot") {
		t.Fatalf("the relay did not start from a snapshot: %v", snapLog.lines)
	}
	if _, partialLog := start(true, true); !partialLog.has("the ledger directory has no genesis") || !partialLog.has("started from a snapshot") || partialLog.has("started from a snapshot beside") {
		t.Fatalf("a relay with a ledger without a genesis did not start from a snapshot: %v", partialLog.lines)
	}
	if _, err := os.Stat(filepath.Join(snapDir, "ledger", ledger.SnapshotFile)); err != nil {
		t.Fatal(err)
	}
	fullDir, fullLog := start(false, false)
	if fullLog.has("started from a snapshot") {
		t.Fatal("a relay with snapshots off started from one")
	}
	a, err := ledger.Open(filepath.Join(snapDir, "ledger"), fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ledger.Open(filepath.Join(fullDir, "ledger"), fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []*ledger.Ledger{a, b} {
		if l.Height() < uint64(top) {
			t.Fatalf("a relay at %d, below the trusted block %d", l.Height(), top)
		}
		c.WaitHeight(0, int64(l.Height())+1)
		if want, got := c.AppHash(0, int64(l.Height())+1), l.State().AppHash(); string(want) != string(got[:]) {
			t.Fatalf("a relay's state at %d is not the anchor's", l.Height())
		}
	}
}
