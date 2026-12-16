package mobile

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cometbft/cometbft/privval"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/run"
	"github.com/crn4/writ/anchor"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/tmpbin"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var anchorBin string

const (
	ttl      = 8 * time.Second
	settings = `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s", "window": "20s"}, "loop": {"tick": "300ms", "sweep": "10s", "step": "2s"},
"header_check_timeout": "10s", "memory_limit": 0, "procs": 0, "endpoint_loopback": true, "server_check": "500ms", "server_switch": "8s"}`
)

const childEnv = "WRIT_PHONE_CHILD"

func child(dir string) {
	b, err1 := os.ReadFile(filepath.Join(dir, "bundle"))
	k, err2 := os.ReadFile(filepath.Join(dir, "keys"))
	if err := errors.Join(err1, err2); err != nil {
		panic(err)
	}
	info, err := Inspect(b, k)
	if err != nil {
		panic(err)
	}
	addr := netip.MustParseAddr(info.Address)
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(settings), 0o600); err != nil {
		panic(err)
	}
	c, err := Start(dir, b, k, netTUN(&addr, nil))
	if err != nil {
		panic(err)
	}
	for start := time.Now(); !c.Status().Up; time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 30*time.Second {
			panic("not up")
		}
	}
	runtime.GC()
	heap, total, goroutines := Memory()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	fmt.Printf("heap %d inuse %d total %d sys %d goroutines %d\n", heap, ms.HeapInuse, total, ms.Sys, goroutines)
	c.Stop()
	os.Exit(0)
}

func TestMain(m *testing.M) {
	flag.Parse()
	if dir := os.Getenv(childEnv); dir != "" {
		child(dir)
	}
	if testing.Short() {
		os.Exit(m.Run())
	}
	dir, err := tmpbin.Dir()
	if err != nil {
		panic(err)
	}
	if anchorBin, err = anchortest.Build(dir); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type sleepClock struct{ frozen atomic.Pointer[uint64] }

func (s *sleepClock) Seconds() (uint64, error) {
	if f := s.frozen.Load(); f != nil {
		return *f, nil
	}
	return clock.Seconds()
}

func (s *sleepClock) Boot() (fresh.BootID, error) { return clock.Boot() }

func (s *sleepClock) sleep(d time.Duration) {
	now, err := clock.Seconds()
	if err != nil {
		panic(err)
	}
	s.frozen.Store(&now)
	time.Sleep(d)
	s.frozen.Store(nil)
}

func path(labels ...string) op.Path {
	p, err := op.NewPath(labels...)
	if err != nil {
		panic(err)
	}
	return p
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

type network struct {
	t       *testing.T
	c       *anchortest.Cluster
	admin   sig.PrivateKey
	counter uint64
	srvKeys *keys.Keys
	srvAddr netip.Addr
	srvPort uint16
	phone   []byte
	allow   op.FactRef
	heights map[string]int64
	server  *run.Agent
	cancel  context.CancelFunc
	done    chan error
}

func (n *network) draft(kind op.Kind, body func(*op.Body)) (*draft.Draft, op.FactRef) {
	n.counter++
	o := op.Op{ChainID: []byte(anchortest.ChainID), NotAfter: uint64(time.Now().Unix()) + params.Day, Author: anchortest.Pub(&n.admin).ID(),
		HasEra: true, Era: op.EraRef{Counter: 1}, Counter: n.counter, Kind: kind}
	body(&o.Body)
	lim := params.Default().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		n.t.Fatal(err)
	}
	if _, err := d.Sign(&n.admin, rand.Reader); err != nil {
		n.t.Fatal(err)
	}
	return d, op.FactRef{Author: o.Author, Counter: n.counter}
}

func (n *network) submit(name string, d *draft.Draft) {
	env, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		n.t.Fatal(err)
	}
	n.heights[name] = n.c.Submit(0, env)
}

func freePort(t *testing.T) uint16 {
	for range 64 {
		c4, err := net.ListenUDP("udp4", &net.UDPAddr{})
		if err != nil {
			t.Fatal(err)
		}
		port := c4.LocalAddr().(*net.UDPAddr).Port
		c6, err := net.ListenUDP("udp6", &net.UDPAddr{Port: port})
		c4.Close()
		if err == nil {
			c6.Close()
			return uint16(port)
		}
	}
	t.Fatal("no UDP port free in both families")
	return 0
}

func newNetwork(t *testing.T) *network {
	return newNetworkOn(t, anchortest.New(t, anchorBin, 1))
}

func newNetworkOn(t *testing.T, c *anchortest.Cluster) *network {
	c.WaitHeight(0, 3)
	n := &network{t: t, c: c, admin: anchortest.Key(t, "admin"), heights: map[string]int64{}}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&n.admin), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*params.Day}
	n.heights["grant"] = c.Submit(0, c.Sign(&grant, true, &n.admin))
	var err error
	if n.srvKeys, err = keys.Generate(rand.Reader); err != nil {
		t.Fatal(err)
	}
	n.srvAddr = netip.AddrFrom16(dataplane.Address(c.G.Params.NetworkPrefix, n.srvKeys.NodePublic().Bytes))
	n.srvPort = freePort(t)
	n.phone = newKeys(t)
	pk := must(keys.Parse(n.phone))

	srv, _ := n.draft(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.srvKeys.NodePublic(), WireGuard: n.srvKeys.WireGuardPublic(), Owner: op.Owner{Area: path("t1")}, Name: []byte("server"),
			Tags: must(op.NewPaths(path("t1", "server")))}
	})
	if _, err := srv.Sign(&n.srvKeys.Node, rand.Reader); err != nil {
		t.Fatal(err)
	}
	n.submit("server", srv)
	phone, _ := n.draft(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: pk.NodePublic(), WireGuard: pk.WireGuardPublic(), Owner: op.Owner{Area: path("t1")}, Name: []byte("phone"),
			Tags: must(op.NewPaths(path("t1", "phone")))}
	})
	b := n.bundle(c.URL(0))
	text, err := Describe(b, []byte(base64.StdEncoding.EncodeToString(phone.Append(nil))))
	if err != nil || !strings.Contains(text, "phone") {
		t.Fatalf("describe: %q %v", text, err)
	}
	signed, err := Sign(b, n.phone, []byte(base64.StdEncoding.EncodeToString(phone.Append(nil))))
	if err != nil {
		t.Fatal(err)
	}
	lim := params.Default().Limits
	back, err := draft.Decode(must(base64.StdEncoding.DecodeString(string(signed))), &lim)
	if err != nil {
		t.Fatal(err)
	}
	n.submit("phone", back)
	allow, ref := n.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "phone")}, Destination: op.Tag{Path: path("t1", "server")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 3000, High: 3000})), Prefixes: must(op.NewPrefixes())}}
	})
	n.submit("allow", allow)
	n.allow = ref
	n.startServer()
	return n
}

func (n *network) bundle(url string) []byte {
	return n.bundleAt(url, 2)
}

func (n *network) bundleAt(url string, h int64) []byte {
	return makeBundle(n.t, &n.c.G, url, []genesis.Key{n.c.G.Anchors[0].Freshness}, uint64(h), [32]byte(n.c.BlockHash(0, h)), n.srvKeys.NodePublic(),
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.srvPort), "server.t1.writ.internal")
}

func (n *network) startServer() {
	t := n.t
	gb, err := genesis.Marshal(&n.c.G)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	sock, err := os.MkdirTemp("", "wm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sock) })
	cfg := config.Default()
	cfg.Dir, cfg.Genesis = t.TempDir(), gen
	cfg.Anchors = nil
	for i := range n.c.G.Anchors {
		cfg.Anchors = append(cfg.Anchors, config.Anchor{URL: n.c.URL(i)})
	}
	cfg.Light.TrustHeight, cfg.Light.TrustHash = 2, hex.EncodeToString(n.c.BlockHash(0, 2))
	cfg.Light.ClockDrift = config.Duration(60 * time.Second)
	cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(ttl), config.Duration(12*time.Second), config.Duration(2*time.Second)
	cfg.Freshness.Lag = config.Duration(8 * time.Second)
	cfg.Filter.Capacity, cfg.Filter.PerPeer = 1<<14, 1<<12
	cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
	cfg.Tunnel.ListenPort = n.srvPort
	cfg.Endpoints.Interval, cfg.Endpoints.Discover, cfg.Endpoints.Loopback = config.Duration(time.Second), false, true
	cfg.Endpoints.Advertise = []string{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.srvPort).String()}
	cfg.DNS.Enabled = false
	cfg.Control.Socket = filepath.Join(sock, "s")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	td, tnet, err := netstack.CreateNetTUN([]netip.Addr{n.srvAddr}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	a, err := run.Open(context.Background(), cfg, n.srvKeys, td, conn.NewStdNetBind(), slog.New(slog.DiscardHandler), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(n.srvAddr, 3000))
	if err != nil {
		t.Fatal(err)
	}
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "grafana") }))
	ctx, cancel := context.WithCancel(context.Background())
	n.server, n.cancel, n.done = a, cancel, make(chan error, 1)
	go func() { n.done <- a.Run(ctx) }()
	t.Cleanup(func() {
		n.cancel()
		<-n.done
		l.Close()
	})
	within(t, 60*time.Second, "the server up with the phone as its peer", func() bool { st := a.Status(); return st.Up && st.Peers == 1 })
}

func within(t *testing.T, limit time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	limit *= slow
	start := time.Now()
	for !ok() {
		if time.Since(start) > limit {
			t.Fatalf("%s: not within %v", what, limit)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return time.Since(start)
}

type phone struct {
	t    *testing.T
	core *Core
	net  *netstack.Net
	addr netip.Addr
}

func (n *network) startPhone(dir string, b []byte, clk Clock) *phone {
	n.t.Helper()
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(settings), 0o600); err != nil {
		n.t.Fatal(err)
	}
	p := &phone{t: n.t, addr: address(n.t, b, n.phone)}
	c, err := start(dir, b, n.phone, netTUN(&p.addr, &p.net), conn.NewStdNetBind(), clk)
	if err != nil {
		n.t.Fatal(err)
	}
	n.t.Cleanup(c.Stop)
	p.core = c
	return p
}

func (p *phone) get(to netip.Addr, wait time.Duration) bool {
	client := &http.Client{Timeout: slow * wait, Transport: &http.Transport{DialContext: p.net.DialContext, DisableKeepAlives: true}}
	res, err := client.Get("http://" + netip.AddrPortFrom(to, 3000).String() + "/")
	if err != nil {
		return false
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return err == nil && string(b) == "grafana"
}

func (p *phone) peers() [][32]byte {
	stats, err := p.core.tun.Stats(nil)
	if err != nil {
		p.t.Fatal(err)
	}
	var out [][32]byte
	for _, s := range stats {
		out = append(out, s.WireGuard)
	}
	return out
}

func TestPhone(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	n := newNetwork(t)
	dir := t.TempDir()
	b := n.bundle(n.c.URL(0))
	clk := &sleepClock{}
	p := n.startPhone(dir, b, clk)
	took := within(t, 10*time.Second, "the server by address", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	t.Logf("the server reached %v after Start", took)
	if took > 2*time.Second && !race {
		t.Fatalf("the server reached %v after Start, want at most 2s", took)
	}
	st := p.core.Status()
	heap, total, _ := Memory()
	t.Logf("after the first access: Go heap %d KiB, Go memory %d KiB, goroutines %d", heap>>10, total>>10, st.Goroutines)
	if !st.Running || !st.Fresh || !st.Up || st.Peers != 1 || st.Standing != "trusted" || st.Conflicts != 0 || st.Height < uint64(n.heights["allow"]) ||
		st.Trusted != int64(st.Height) || st.Address != p.addr.String() || st.Server != n.srvAddr.String() {
		t.Fatalf("status %+v", st)
	}
	if peers := p.peers(); len(peers) != 1 || peers[0] != n.srvKeys.WireGuardPublic() {
		t.Fatalf("peers %x", peers)
	}
	if want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.srvPort).String(); st.ServerAt != want {
		t.Fatalf("server endpoint %s from %s, want %s", st.ServerAt, st.ServerFrom, want)
	}
	alone := t.TempDir()
	if err := errors.Join(os.WriteFile(filepath.Join(alone, "bundle"), b, 0o600), os.WriteFile(filepath.Join(alone, "keys"), n.phone, 0o600)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), childEnv+"="+alone, "GOMAXPROCS=2")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the phone alone: %v\n%s", err, out)
	}
	t.Logf("the phone core alone in a process, after Start and GC: %s", strings.TrimSpace(string(out)))
	within(t, ttl, "a server lookup after the plan", func() bool { return p.core.Status().ServerSeen != 0 })
	time.Sleep(1100 * time.Millisecond)
	asleep := p.core.Status().ServerSeen
	clk.sleep(ttl + 2*time.Second)
	p.core.Wake()
	if p.core.Gate.Fresh() || len(p.peers()) != 0 {
		t.Fatal("the tunnel is up after a sleep longer than the TTL")
	}
	took = within(t, ttl, "the server after waking", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	t.Logf("the server reached %v after Wake", took)

	within(t, ttl, "a server lookup after waking", func() bool { return p.core.Status().ServerSeen > asleep })
	time.Sleep(1100 * time.Millisecond)
	looked := p.core.Status().ServerSeen
	p.core.PathChanged()
	within(t, ttl, "the server after a path change", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	within(t, ttl, "a server lookup after a path change", func() bool { return p.core.Status().ServerSeen > looked })

	p.core.Stop()
	if st := p.core.Status(); st.Running {
		t.Fatalf("a stopped core runs: %+v", st)
	}
	saved, err := decodeRoot(must(os.ReadFile(filepath.Join(dir, rootFile))))
	if err != nil {
		t.Fatal(err)
	}
	if saved.trust.Height <= 2 {
		t.Fatalf("the trusted head was not kept: %d", saved.trust.Height)
	}
	p = n.startPhone(dir, b, clk)
	took = within(t, 10*time.Second, "the server after a restart", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	t.Logf("the server reached %v after a restart", took)
	if took > 2*time.Second && !race {
		t.Fatalf("the server reached %v after a restart, want at most 2s", took)
	}
	for _, line := range thisRun(p.core.Status().Log) {
		if strings.Contains(line, "a new ledger") {
			t.Fatalf("the restart started over: %s", line)
		}
	}

	d, _ := n.draft(op.KindRetract, func(b *op.Body) { b.Retract = op.Retract{Facts: must(op.NewFactRefs(n.allow))} })
	n.submit("retract", d)
	took = within(t, ttl, "the cut after the Retract", func() bool { return !p.get(n.srvAddr, 300*time.Millisecond) })
	t.Logf("the access was cut %v after the Retract committed", took)
	within(t, ttl, "the phone's own plan without the server", func() bool { st := p.core.Status(); return st.Peers == 0 && st.Height >= uint64(n.heights["retract"]) })
	p.core.Stop()
}

type proxy struct {
	t       *testing.T
	c       *anchortest.Cluster
	srv     *httptest.Server
	up      *http.Client
	pv      *privval.FilePV
	mu      sync.Mutex
	edit    func(r *block.Record) bool
	touched atomic.Int32
}

func newProxy(t *testing.T, c *anchortest.Cluster) *proxy {
	fk, err := anchor.LoadFreshness(filepath.Join(c.TN.Home(0), anchor.FreshnessFile))
	if err != nil {
		t.Fatal(err)
	}
	pk := fk.Public()
	id := must(op.NewPubKey(pk.Alg(), pk.AppendBytes(nil))).ID()
	cert, err := anchortls.New(&fk, id, []byte(c.G.ChainID), time.Now().Add(-time.Hour), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(c.TN.Home(0), "config")
	p := &proxy{t: t, c: c, up: &http.Client{Transport: &http.Transport{TLSClientConfig: c.TLS()}},
		pv: privval.LoadFilePVEmptyState(filepath.Join(home, "priv_validator_key.json"), filepath.Join(t.TempDir(), "state.json"))}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(p.serve))
	p.srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	p.srv.StartTLS()
	t.Cleanup(p.srv.Close)
	return p
}

func (p *proxy) URL() string { return p.srv.URL }

func (p *proxy) set(edit func(r *block.Record) bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.edit = edit
	p.touched.Store(0)
}

func (p *proxy) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, p.c.URL(0)+r.URL.Path, bytes.NewReader(body))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req.Header.Set("Content-Type", r.Header.Get("Content-Type"))
	res, err := p.up.Do(req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	out, err := io.ReadAll(res.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if r.URL.Path == "/blocks" && res.StatusCode == http.StatusOK {
		out = p.rewrite(out)
	}
	w.WriteHeader(res.StatusCode)
	w.Write(out)
}

func (p *proxy) rewrite(b []byte) []byte {
	p.mu.Lock()
	edit := p.edit
	p.mu.Unlock()
	if edit == nil {
		return b
	}
	page, err := follow.DecodePage(b)
	if err != nil {
		p.t.Errorf("the anchor's page: %v", err)
		return b
	}
	kept := page.Blocks[:0]
	for i := range page.Blocks {
		r := page.Blocks[i]
		keep := edit(&r)
		if keep {
			kept = append(kept, r)
		}
	}
	out := codec.AppendArray(nil, 2)
	out = codec.AppendUint(out, uint64(page.Last))
	out = codec.AppendArray(out, uint64(len(kept)))
	for i := range kept {
		out = block.AppendRecord(out, &kept[i].Header, &kept[i].Commit, kept[i].Txs)
	}
	return out
}

func (p *proxy) resign(r *block.Record) {
	data := block.DataHash(r.Txs)
	r.Header.Data = data[:]
	hash, ok := r.Header.Hash()
	if !ok {
		p.t.Error("no header hash")
		return
	}
	r.Commit.BlockID.Hash = hash[:]
	for i := range r.Commit.Sigs {
		s := &r.Commit.Sigs[i]
		if s.Flag != block.FlagCommit {
			continue
		}
		sg, err := p.pv.Key.PrivKey.Sign(block.AppendSignBytes(nil, []byte(p.c.G.ChainID), &r.Commit, s.Time))
		if err != nil {
			p.t.Error(err)
			return
		}
		s.Signature = sg
	}
}

func TestPhoneRefusesForgedHistory(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	n := newNetwork(t)
	px := newProxy(t, n.c)
	b := n.bundle(px.URL())
	at := n.heights["allow"]

	thief := anchortest.Key(t, "thief")
	thiefNode := must(keys.Generate(rand.Reader))
	o := op.Op{ChainID: []byte(anchortest.ChainID), NotAfter: uint64(time.Now().Unix()) + params.Day, Author: anchortest.Pub(&thief).ID(),
		HasEra: true, Era: op.EraRef{Counter: 1}, Counter: 1, Kind: op.KindEnroll}
	o.Body.Enroll = op.Enroll{Node: thiefNode.NodePublic(), WireGuard: thiefNode.WireGuardPublic(), Owner: op.Owner{Area: path("t1")}, Name: []byte("server"),
		Tags: must(op.NewPaths(path("t1", "server")))}
	lim := params.Default().Limits
	forged := must(draft.New(&o, op.KeyID{}, &lim))
	for _, k := range []*sig.PrivateKey{&thief, &thiefNode.Node} {
		if _, err := forged.Sign(k, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	forgedTx := must(forged.AppendEnvelope(nil, 1))

	for _, tc := range []struct {
		name   string
		edit   func(r *block.Record) bool
		access bool
		stops  string
	}{
		{"an honest anchor through the proxy", func(*block.Record) bool { return true }, true, ""},
		{"a commit without a quorum", func(r *block.Record) bool {
			if r.Header.Height == at {
				px.touched.Add(1)
				for i := range r.Commit.Sigs {
					r.Commit.Sigs[i] = block.Sig{Flag: block.FlagAbsent}
				}
			}
			return true
		}, false, ""},
		{"a commit signed by another key", func(r *block.Record) bool {
			if r.Header.Height == at {
				px.touched.Add(1)
				for i := range r.Commit.Sigs {
					r.Commit.Sigs[i].Signature = bytes.Repeat([]byte{1}, block.SignatureSize)
				}
			}
			return true
		}, false, ""},
		{"a forged Enroll of another key under the server's name", func(r *block.Record) bool {
			if r.Header.Height == at {
				px.touched.Add(1)
				r.Txs = append(r.Txs, forgedTx)
				px.resign(r)

			}
			return true
		}, true, ""},
		{"a withheld block", func(r *block.Record) bool {
			if r.Header.Height == at {
				px.touched.Add(1)
				return false
			}
			return true
		}, false, "skip a block that changes the state"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			px.set(tc.edit)
			p := n.startPhone(t.TempDir(), b, clock.System{})
			defer p.core.Stop()
			defer func() {
				if t.Failed() {
					t.Logf("server %+v; phone peers %+v", n.server.Status(), must(p.core.tun.Stats(nil)))
					for _, l := range p.core.Status().Log {
						t.Log(l)
					}
				}
			}()
			if tc.access {
				within(t, 10*time.Second, "the server", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
			}
			deadline := time.Now().Add(ttl)
			missed := false
			for time.Now().Before(deadline) {
				reached := p.get(n.srvAddr, time.Second)
				if st := p.core.Status(); !reached && tc.access && !missed && st.Fresh && st.Up && st.Peers == 1 {
					missed = true
					t.Logf("one request without an answer while the status is healthy: %+v", st)
					within(t, 5*time.Second, "the server again", func() bool { return p.get(n.srvAddr, time.Second) })
					reached = true
				}
				time.Sleep(250 * time.Millisecond)
				if reached != tc.access {
					t.Fatalf("access %v, want %v; status %+v", reached, tc.access, p.core.Status())
				}
				for _, k := range p.peers() {
					if k != n.srvKeys.WireGuardPublic() {
						t.Fatalf("a peer %x that is not the server", k)
					}
				}
			}
			st := p.core.Status()
			if tc.name != "an honest anchor through the proxy" && px.touched.Load() == 0 {
				t.Fatal("the proxy never saw the block")
			}
			if tc.stops != "" && (st.Running || st.Standing != "refused" || !strings.Contains(st.Refusal, tc.stops)) {
				t.Fatalf("status %+v", st)
			}
			if tc.access && st.Height < uint64(at) {
				t.Fatalf("the edited block was not applied: %+v", st)
			}
			if !tc.access && tc.stops == "" && (!st.Running || st.Standing != "trusted" || st.Height < uint64(n.heights["phone"])) {
				t.Fatalf("the phone did not apply the blocks below the edited one: %+v", st)
			}
			if !tc.access && (st.Up || st.Height >= uint64(at)) {
				t.Fatalf("status %+v", st)
			}
			t.Logf("status: fresh %v, up %v, height %d, standing %s %s, error %q", st.Fresh, st.Up, st.Height, st.Standing, st.Refusal, st.Error)
		})
	}
}

func TestPhoneBackAfterTheTrustingPeriod(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	n := newNetwork(t)
	url := n.c.URL(0)
	pkgAt := func(h int64) []byte {
		return makeBundle(t, &n.c.G, url, []genesis.Key{n.c.G.Anchors[0].Freshness}, uint64(h), [32]byte(n.c.BlockHash(0, h)), n.srvKeys.NodePublic(),
			netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.srvPort), "server.t1.writ.internal")
	}
	short := strings.Replace(settings, `"memory_limit"`, `"trust_period": "25s", "memory_limit"`, 1)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(short), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(b []byte) *phone {
		p := &phone{t: t, addr: address(t, b, n.phone)}
		c, err := start(dir, b, n.phone, netTUN(&p.addr, &p.net), conn.NewStdNetBind(), clock.System{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Stop)
		p.core = c
		return p
	}
	reach := func(p *phone, limit time.Duration) bool {
		for end := time.Now().Add(slow * limit); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if p.get(n.srvAddr, 300*time.Millisecond) {
				return true
			}
		}
		return false
	}
	newLedger := func(p *phone) bool {
		return slices.ContainsFunc(thisRun(p.core.Status().Log), func(l string) bool { return strings.Contains(l, "a new ledger") })
	}
	old := pkgAt(n.c.Height(0) - 1)
	p := run(old)
	if !reach(p, 15*time.Second) {
		t.Fatal("no access on the first start")
	}
	p.core.Stop()
	before, err := os.ReadFile(filepath.Join(dir, ledgerDir, ledger.BlocksFile))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Second)
	p = run(old)
	for end := time.Now().Add(slow * 10 * time.Second); time.Now().Before(end) && p.core.Status().Standing != "refused"; time.Sleep(200 * time.Millisecond) {
	}
	if st := p.core.Status(); st.Standing != "refused" || !strings.Contains(st.Refusal, "trusting period") {
		t.Fatalf("the old package after the trusting period: %s %q", st.Standing, st.Refusal)
	}
	p.core.Stop()
	h := n.c.Height(0) - 1
	p = run(pkgAt(h))
	if !reach(p, 20*time.Second) || newLedger(p) {
		t.Fatalf("a newer package after the trusting period: no access or a new ledger: %+v", p.core.Status())
	}
	beside := slices.ContainsFunc(thisRun(p.core.Status().Log), func(l string) bool {
		return strings.Contains(l, "started from a snapshot beside the ledger below the trusted block")
	})
	p.core.Stop()
	after, err := os.ReadFile(filepath.Join(dir, ledgerDir, ledger.BlocksFile))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, rootFile))
	if err != nil {
		t.Fatal(err)
	}
	r, err := decodeRoot(b)
	if err != nil || r.trust.Height < h || !beside || bytes.HasPrefix(after, before) {
		t.Fatalf("root %d (package %d) %v, from a snapshot beside the ledger %v, old ledger kept %v", r.trust.Height, h, err, beside, bytes.HasPrefix(after, before))
	}
}

func TestPhoneFindsTheServer(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	n := newNetwork(t)
	stale := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), freePort(t))
	b := makeBundle(t, &n.c.G, n.c.URL(0), []genesis.Key{n.c.G.Anchors[0].Freshness}, 2, [32]byte(n.c.BlockHash(0, 2)), n.srvKeys.NodePublic(), stale, "server.t1.writ.internal")
	p := n.startPhone(t.TempDir(), b, &sleepClock{})
	if st := p.core.Status(); st.ServerAt != stale.String() || st.ServerFrom != "package" {
		t.Fatalf("before a lookup: %s from %s", st.ServerAt, st.ServerFrom)
	}
	took := within(t, 30*time.Second, "the server through the address it published", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	t.Logf("the server reached %v after Start, its package endpoint wrong", took)
	want := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.srvPort).String()
	if st := p.core.Status(); st.ServerAt != want || st.ServerFrom != "anchor" {
		t.Fatalf("server endpoint %s from %s, want %s from the anchor", st.ServerAt, st.ServerFrom, want)
	}
}

func started(logs []string) bool {
	return slices.ContainsFunc(logs, func(l string) bool { return strings.Contains(l, "msg=\"started from a snapshot\"") })
}

func TestPhoneStartsFromASnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	n := newNetworkOn(t, anchortest.NewTuned(t, anchorBin, 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 }))
	n.c.WaitHeight(0, n.heights["allow"]+3)
	top := n.c.Height(0) - 1
	dir := t.TempDir()
	b := n.bundleAt(n.c.URL(0), top)
	p := n.startPhone(dir, b, &sleepClock{})
	raw, err := os.ReadFile(filepath.Join(dir, rootFile))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := decodeRoot(raw); err != nil || r.trust.Height < top {
		t.Fatalf("the root after a start from a snapshot: %+v %v", r.trust, err)
	}
	within(t, 10*time.Second, "the server by address", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	if logs := p.core.logs.snapshot(); !started(logs) {
		t.Fatalf("the phone did not start from a snapshot:\n%s", strings.Join(logs, "\n"))
	}
	if _, err := os.Stat(filepath.Join(dir, ledgerDir, ledger.SnapshotFile)); err != nil {
		t.Fatal(err)
	}
	st := p.core.Status()
	if st.Standing != "trusted" || st.Height < uint64(top) {
		t.Fatalf("status %+v", st)
	}
	p.core.Stop()
	again := n.startPhone(dir, b, &sleepClock{})
	defer again.core.Stop()
	within(t, 10*time.Second, "the server after a restart", func() bool { return again.get(n.srvAddr, 300*time.Millisecond) })
	logs := strings.Join(thisRun(again.core.logs.snapshot()), "\n")
	if strings.Contains(logs, "replaying it") || strings.Contains(logs, "snapshot") {
		t.Fatalf("the restart did not keep the ledger:\n%s", logs)
	}
	if _, err := os.Stat(filepath.Join(dir, ledgerDir, ledger.SnapshotFile)); err != nil {
		t.Fatal(err)
	}
	again.core.Stop()
	if err := os.Remove(filepath.Join(dir, ledgerDir, ledger.GenesisFile)); err != nil {
		t.Fatal(err)
	}
	partial := n.startPhone(dir, b, &sleepClock{})
	defer partial.core.Stop()
	within(t, 10*time.Second, "the server after a ledger without a genesis", func() bool { return partial.get(n.srvAddr, 300*time.Millisecond) })
	if logs := thisRun(partial.core.logs.snapshot()); !started(logs) || !strings.Contains(strings.Join(logs, "\n"), "has no genesis") {
		t.Fatalf("a ledger without a genesis did not start again from a snapshot:\n%s", strings.Join(logs, "\n"))
	}
	partial.core.Stop()
	off := t.TempDir()
	if err := os.WriteFile(filepath.Join(off, SettingsFile), []byte(strings.TrimSuffix(settings, "}")+`, "snapshot": false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	q := &phone{t: t, addr: address(t, b, n.phone)}
	c, err := start(off, b, n.phone, netTUN(&q.addr, &q.net), conn.NewStdNetBind(), &sleepClock{})
	if err != nil {
		t.Fatal(err)
	}
	q.core = c
	defer c.Stop()
	within(t, 10*time.Second, "the server with snapshots off", func() bool { return q.get(n.srvAddr, 300*time.Millisecond) })
	if _, err := os.Stat(filepath.Join(off, ledgerDir, ledger.SnapshotFile)); !errors.Is(err, os.ErrNotExist) || started(c.logs.snapshot()) {
		t.Fatalf("a phone with snapshots off started from one: %v", err)
	}
}

func TestPhoneWithFourAnchors(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT anchors")
	}
	n := newNetworkOn(t, anchortest.New(t, anchorBin, 4))
	var urls []string
	var keys []genesis.Key
	for i := range 4 {
		urls = append(urls, n.c.URL(i))
		keys = append(keys, n.c.G.Anchors[i].Freshness)
	}
	at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.srvPort)
	one := makeBundle(t, &n.c.G, n.c.URL(0), keys, 2, [32]byte(n.c.BlockHash(0, 2)), n.srvKeys.NodePublic(), at, "server.t1.writ.internal")
	p := n.startPhone(t.TempDir(), one, &sleepClock{})
	within(t, 20*time.Second, "a round with the one anchor of the package", func() bool { return p.core.Status().LastRound != 0 })
	time.Sleep(slow * 3 * time.Second)
	if st := p.core.Status(); st.Fresh || st.RoundOK || st.Height <= 2 {
		t.Fatalf("fresh with the answer of one anchor of four: %+v", st)
	}
	p.core.Stop()
	n.c.Kill(3)
	all := makeBundle(t, &n.c.G, strings.Join(urls, ","), keys, 2, [32]byte(n.c.BlockHash(0, 2)), n.srvKeys.NodePublic(), at, "server.t1.writ.internal")
	p = n.startPhone(t.TempDir(), all, &sleepClock{})
	defer p.core.Stop()
	took := within(t, 20*time.Second, "the server with one anchor of four down", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	if st := p.core.Status(); !st.Fresh || st.Standing != "trusted" {
		t.Fatalf("with three anchors of four: %+v", st)
	}
	t.Logf("the server reached %v after Start with one anchor of four down", took)
}

func TestPhoneBelowTheBaseStartsAgainFromASnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	short := anchortest.BuildTemp(t, "retainshort")
	n := newNetworkOn(t, anchortest.NewTuned(t, short, 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 2 }))
	n.c.WaitHeight(0, n.heights["allow"]+3)
	dir := t.TempDir()
	p := n.startPhone(dir, n.bundleAt(n.c.URL(0), n.c.Height(0)-1), &sleepClock{})
	within(t, 10*time.Second, "the server by address", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	ledgerAt := p.core.Status().Height
	p.core.Stop()
	n.c.Kill(0)
	nc, err := anchor.LoadNodeConfig(n.c.TN.Home(0))
	if err != nil {
		t.Fatal(err)
	}
	nc.App.Retain, nc.App.RetainSeconds = true, 4
	if err := anchor.SaveNodeConfig(n.c.TN.Home(0), &nc); err != nil {
		t.Fatal(err)
	}
	n.c.Start(0)
	n.c.WaitHeight(0, int64(ledgerAt)+1)
	deadline := time.Now().Add(90 * time.Second)
	counter := uint64(2)
	for ; ; counter++ {
		st, err := n.c.Client(0).Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st.SyncInfo.EarliestBlockHeight > int64(ledgerAt)+1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the anchor kept the blocks above the phone's ledger at %d: base %d", ledgerAt, st.SyncInfo.EarliestBlockHeight)
		}
		k := anchortest.Key(t, fmt.Sprintf("member %d", counter))
		n.c.Submit(0, n.c.Grant(&k, counter))
		time.Sleep(time.Second)
	}
	n.c.WaitHeight(0, n.c.Height(0)+1)
	newer := n.c.Height(0) - 1
	nb := n.bundleAt(n.c.URL(0), newer)
	said := func(c *Core, msg string) bool {
		return slices.ContainsFunc(thisRun(c.logs.snapshot()), func(l string) bool { return strings.Contains(l, msg) })
	}
	const stays, skipped, beside = "the ledger stays below the trusted block", "this start keeps the ledger below the trusted block", "started from a snapshot beside the ledger below the trusted block"
	kept := func(c *Core) {
		t.Helper()
		if h := c.l.Height(); h != ledgerAt {
			t.Fatalf("a failed attempt left the ledger at %d, want %d:\n%s", h, ledgerAt, strings.Join(thisRun(c.logs.snapshot()), "\n"))
		}
	}
	if err := os.WriteFile(filepath.Join(dir, ledgerDir+".tried"), []byte(fmt.Sprintf("%d:%s:0:true\n", newer, hex.EncodeToString(n.c.BlockHash(0, newer)))), 0o600); err != nil {
		t.Fatal(err)
	}
	died := n.startPhone(dir, nb, &sleepClock{})
	if !said(died.core, skipped) || said(died.core, beside) {
		t.Fatalf("an attempt the phone died in is tried again in the next start:\n%s", strings.Join(thisRun(died.core.logs.snapshot()), "\n"))
	}
	died.core.Stop()
	kept(died.core)
	n.c.Kill(0)
	busy := n.startPhone(dir, nb, &sleepClock{})
	if !said(busy.core, stays) || !said(busy.core, "no anchor gave a snapshot") {
		t.Fatalf("a phone whose anchors give no snapshot:\n%s", strings.Join(thisRun(busy.core.logs.snapshot()), "\n"))
	}
	busy.core.Stop()
	kept(busy.core)
	n.c.Start(0)
	n.c.WaitHeight(0, newer+1)
	fresh := t.TempDir()
	if err := os.WriteFile(filepath.Join(fresh, SettingsFile), []byte(strings.TrimSuffix(settings, "}")+`, "max_snapshot": 1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	q := &phone{t: t, addr: address(t, nb, n.phone)}
	failed, err := start(fresh, nb, n.phone, netTUN(&q.addr, &q.net), conn.NewStdNetBind(), &sleepClock{})
	if err != nil {
		t.Fatal(err)
	}
	if said(failed, stays) || started(failed.logs.snapshot()) {
		t.Fatalf("a new phone whose snapshot failed tried it again in the same start:\n%s", strings.Join(failed.logs.snapshot(), "\n"))
	}
	failed.Stop()
	k := anchortest.Key(t, "member after the restart")
	n.c.WaitHeight(0, n.c.Submit(0, n.c.Grant(&k, counter))+2)
	newer = n.c.Height(0) - 1
	before, err := os.ReadFile(filepath.Join(dir, rootFile))
	if err != nil {
		t.Fatal(err)
	}
	replaceLedger = func(from, to string) error {
		raw, err := os.ReadFile(filepath.Join(dir, rootFile))
		if err != nil {
			return err
		}
		if r, err := decodeRoot(raw); err != nil || r.trust.Height != newer {
			t.Errorf("the root before the swap: %+v %v", r.trust, err)
		}
		if err := os.Rename(to, to+".old"); err != nil {
			return err
		}
		return ledger.ErrSwap
	}
	t.Cleanup(func() { replaceLedger = ledger.Replace })
	q = &phone{t: t, addr: address(t, n.bundleAt(n.c.URL(0), newer), n.phone)}
	if c, err := start(dir, n.bundleAt(n.c.URL(0), newer), n.phone, netTUN(&q.addr, &q.net), conn.NewStdNetBind(), &sleepClock{}); !errors.Is(err, ledger.ErrSwap) {
		if c != nil {
			c.Stop()
		}
		t.Fatalf("a start whose swap could not put the ledger back: %v", err)
	}
	replaceLedger = ledger.Replace
	again := n.startPhone(dir, n.bundleAt(n.c.URL(0), newer), &sleepClock{})
	defer again.core.Stop()
	if !said(again.core, "a replacement of the ledger was cut short") {
		t.Fatalf("the start after a failed swap did not put the ledger back:\n%s", strings.Join(thisRun(again.core.logs.snapshot()), "\n"))
	}
	raw, err := os.ReadFile(filepath.Join(dir, rootFile))
	if err != nil {
		t.Fatal(err)
	}
	if r, err := decodeRoot(raw); err != nil || r.trust.Height != newer {
		t.Fatalf("the root saved by a start beside the ledger: %+v %v", r.trust, err)
	}
	within(t, 10*time.Second, "the server after a start below the base", func() bool { return again.get(n.srvAddr, 300*time.Millisecond) })
	if !said(again.core, beside) {
		t.Fatalf("the phone below the base did not start again from a snapshot:\n%s", strings.Join(thisRun(again.core.logs.snapshot()), "\n"))
	}
	again.core.Stop()
	if err := os.WriteFile(filepath.Join(dir, rootFile), before, 0o600); err != nil {
		t.Fatal(err)
	}
	cut := n.startPhone(dir, n.bundleAt(n.c.URL(0), newer), &sleepClock{})
	defer cut.core.Stop()
	within(t, 10*time.Second, "the server after a start killed before it saved the root", func() bool { return cut.get(n.srvAddr, 300*time.Millisecond) })
	if logs := strings.Join(thisRun(cut.core.logs.snapshot()), "\n"); strings.Contains(logs, "snapshot") || strings.Contains(logs, "replaying it") {
		t.Fatalf("a start killed before it saved the root did not keep the new ledger:\n%s", logs)
	}
}

type rebootClock struct{ boot fresh.BootID }

func (r rebootClock) Seconds() (uint64, error)    { return clock.Seconds() }
func (r rebootClock) Boot() (fresh.BootID, error) { return r.boot, nil }

func TestPhoneAfterAnAnchorRemoval(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT anchors")
	}
	for _, reboot := range []bool{false, true} {
		t.Run(fmt.Sprintf("reboot %v", reboot), func(t *testing.T) {
			n := newNetworkOn(t, anchortest.New(t, anchorBin, 3))
			n.c.WaitTime(0, n.c.Upgrade(0, 1, 2))
			var urls []string
			var keys []genesis.Key
			for i := range 3 {
				urls = append(urls, n.c.URL(i))
				keys = append(keys, n.c.G.Anchors[i].Freshness)
			}
			at := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), n.srvPort)
			b := makeBundle(t, &n.c.G, strings.Join(urls, ","), keys, 2, [32]byte(n.c.BlockHash(0, 2)), n.srvKeys.NodePublic(), at, "server.t1.writ.internal")
			dir := t.TempDir()
			p := n.startPhone(dir, b, &sleepClock{})
			within(t, 60*time.Second, "fresh with three anchors", func() bool { return p.core.Status().Fresh })
			p.core.Stop()
			if reboot {
				time.Sleep(time.Duration(config.Default().Light.ClockDrift) + 5*time.Second)
			}
			raw, err := hex.DecodeString(n.c.G.Anchors[2].Validator)
			if err != nil {
				t.Fatal(err)
			}
			rv, err := op.NewValidators(op.ValidatorKey(raw))
			if err != nil {
				t.Fatal(err)
			}
			o := op.Op{Counter: 3, Kind: op.KindAnchorSet}
			o.Body.AnchorSet = op.AnchorSet{Remove: rv}
			h := n.c.Submit(0, n.c.Sign(&o, true))
			n.c.WaitHeight(0, h+2)
			n.c.Kill(2)
			var clk Clock = &sleepClock{}
			if reboot {
				clk = rebootClock{boot: fresh.BootID{0xee}}
			}
			p = n.startPhone(dir, b, clk)
			within(t, 60*time.Second, "fresh after the removal of one anchor of three", func() bool {
				st := p.core.Status()
				return st.Fresh && st.Height >= uint64(h+2)
			})
			within(t, 30*time.Second, "the server after the removal", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
		})
	}
}

func TestWritePhoneDataDirFixture(t *testing.T) {
	if os.Getenv("WRIT_PHONE_FIXTURE") != "chain" {
		t.Skip("writes the next testdata/datadir-N from a phone that followed a chain, with WRIT_PHONE_FIXTURE=chain")
	}
	out := nextFixtureDir(t)
	n := newNetworkOn(t, anchortest.NewTuned(t, anchorBin, 1, func(tn *anchor.Testnet) { tn.Snapshots, tn.Keep = 1, 64 }))
	n.c.WaitHeight(0, n.heights["allow"]+3)
	top := n.c.Height(0) - 1
	dir := t.TempDir()
	b := n.bundleAt(n.c.URL(0), top)
	p := n.startPhone(dir, b, fixtureClock{})
	within(t, 10*time.Second, "the server by address", func() bool { return p.get(n.srvAddr, 300*time.Millisecond) })
	k := anchortest.Key(t, "fixture member")
	n.c.Submit(0, n.c.Grant(&k, 2))
	within(t, 60*time.Second, "a trusted head at the ledger's height, above the package's block, over blocks of its own", func() bool {
		raw, err := os.ReadFile(filepath.Join(dir, rootFile))
		if err != nil {
			return false
		}
		r, err := decodeRoot(raw)
		blocks, _ := os.Stat(filepath.Join(dir, ledgerDir, "blocks"))
		return err == nil && r.trust.Height > top && blocks != nil && blocks.Size() > 0 && p.core.Gate.Granted() > 0
	})
	p.core.Stop()
	r, err := decodeRoot(must(os.ReadFile(filepath.Join(dir, rootFile))))
	if err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(filepath.Join(dir, ledgerDir), fold.Ed25519P256{})
	if err != nil || l.Height() != uint64(r.trust.Height) {
		t.Fatalf("the ledger stopped at another height than its trusted head %d; write the fixture again: %v", r.trust.Height, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ledgerDir, ledger.SnapshotFile)); err != nil {
		t.Fatalf("the phone did not start from a snapshot: %v", err)
	}
	st, err := fresh.DecodeRuleState(must(os.ReadFile(filepath.Join(dir, freshFile))))
	if err != nil || !st.Grant.OK {
		t.Fatalf("no grant saved: %v", err)
	}
	copyTree(t, dir, filepath.Join(out, "dir"))
	if err := os.WriteFile(filepath.Join(out, "bundle"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "keys"), n.phone, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "grant"), []byte(fmt.Sprintf("%d %d\n", st.Grant.Height, st.Grant.Time)), 0o600); err != nil {
		t.Fatal(err)
	}
}
