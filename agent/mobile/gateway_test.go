package mobile

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/relayd"
	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/agent/run"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const gatewaySettings = `{"freshness": {"ttl": "8s", "slack": "12s", "timeout": "2s", "lag": "8s", "window": "20s"}, "loop": {"tick": "300ms", "sweep": "10s", "step": "2s"},
"header_check_timeout": "10s", "memory_limit": 0, "procs": 0, "relay_register": "2s", "relay_timeout": "1s"}`

var (
	target  = netip.MustParseAddr("198.51.100.7")
	outside = netip.MustParseAddr("198.51.100.200")
	noRoute = netip.MustParseAddr("203.0.113.5")
)

type author struct {
	t       *testing.T
	c       *anchortest.Cluster
	key     sig.PrivateKey
	era     op.EraRef
	counter uint64
}

func (a *author) issue(kind op.Kind, body func(*op.Body), extra ...*sig.PrivateKey) (op.FactRef, int64) {
	a.counter++
	o := op.Op{Author: anchortest.Pub(&a.key).ID(), HasEra: true, Era: a.era, Counter: a.counter, Kind: kind}
	body(&o.Body)
	h := a.c.Submit(0, a.c.Sign(&o, false, append([]*sig.PrivateKey{&a.key}, extra...)...))
	return op.FactRef{Author: o.Author, Counter: a.counter}, h
}

type counted struct {
	ln    *net.UDPConn
	up    *net.UDPConn
	peer  atomic.Pointer[netip.AddrPort]
	data  atomic.Int64
	hello atomic.Int64
}

func newCounted(t *testing.T, to netip.AddrPort) *counted {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	up, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(to))
	if err != nil {
		t.Fatal(err)
	}
	p := &counted{ln: ln, up: up}
	go p.pump()
	go p.back()
	t.Cleanup(func() {
		ln.Close()
		up.Close()
	})
	return p
}

func (p *counted) addr() netip.AddrPort { return p.ln.LocalAddr().(*net.UDPAddr).AddrPort() }

func (p *counted) pump() {
	buf := make([]byte, 2048)
	for {
		n, from, err := p.ln.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		p.peer.Store(&from)
		switch {
		case relay.IsData(buf[:n]):
			p.data.Add(1)
		default:
			p.hello.Add(1)
		}
		p.up.Write(buf[:n])
	}
}

func (p *counted) back() {
	buf := make([]byte, 2048)
	for {
		n, err := p.up.Read(buf)
		if err != nil {
			return
		}
		if to := p.peer.Load(); to != nil {
			p.ln.WriteToUDPAddrPort(buf[:n], *to)
		}
	}
}

func writeGenesis(t *testing.T, g *genesis.Genesis) string {
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	return gen
}

func trustAt(c *anchortest.Cluster, l *config.Light, fr *config.Freshness) {
	l.TrustHeight, l.TrustHash = 2, hex.EncodeToString(c.BlockHash(0, 2))
	l.ClockDrift = config.Duration(60 * time.Second)
	fr.TTL, fr.Slack, fr.Timeout = config.Duration(ttl), config.Duration(12*time.Second), config.Duration(2*time.Second)
	fr.Lag = config.Duration(8 * time.Second)
}

func startRelay(t *testing.T, c *anchortest.Cluster, gen string) *relayd.Relay {
	cfg := config.DefaultRelay()
	cfg.Dir, cfg.Genesis = t.TempDir(), gen
	cfg.Anchors = []config.Anchor{{URL: c.URL(0)}}
	trustAt(c, &cfg.Light, &cfg.Freshness)
	cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
	cfg.Relay.Listen = "127.0.0.1:0"
	r, err := relayd.Open(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return r
}

func startGateway(t *testing.T, c *anchortest.Cluster, gen string, k *keys.Keys, via netip.AddrPort, addrs []netip.Addr) *run.Agent {
	a, _ := startGatewayNet(t, c, gen, k, via, addrs)
	return a
}

func startGatewayNet(t *testing.T, c *anchortest.Cluster, gen string, k *keys.Keys, via netip.AddrPort, addrs []netip.Addr) (*run.Agent, *netstack.Net) {
	sock, err := os.MkdirTemp("", "wg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sock) })
	cfg := config.Default()
	cfg.Dir, cfg.Genesis = t.TempDir(), gen
	cfg.Anchors = []config.Anchor{{URL: c.URL(0), Relay: via.String()}}
	trustAt(c, &cfg.Light, &cfg.Freshness)
	cfg.Filter.Capacity, cfg.Filter.PerPeer = 1<<14, 1<<12
	cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
	cfg.Endpoints.Interval, cfg.Endpoints.Discover = config.Duration(time.Second), false
	cfg.DNS.Enabled = false
	cfg.Gateway.Enabled = true
	cfg.Tunnel.ListenPort = freePort(t)
	cfg.Control.Socket = filepath.Join(sock, "s")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	td, tnet, err := netstack.CreateNetTUN(addrs, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	a, err := run.Open(context.Background(), cfg, k, td, conn.NewStdNetBind(), slog.New(slog.DiscardHandler), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, at := range addrs[1:] {
		l, err := tnet.ListenTCPAddrPort(netip.AddrPortFrom(at, 3000))
		if err != nil {
			t.Fatal(err)
		}
		go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "grafana") }))
		t.Cleanup(func() { l.Close() })
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return a, tnet
}

func (p *phone) reach(to netip.Addr, wait time.Duration) bool {
	client := &http.Client{Timeout: slow * wait, Transport: &http.Transport{DialContext: p.net.DialContext, DisableKeepAlives: true}}
	res, err := client.Get("http://" + netip.AddrPortFrom(to, 3000).String() + "/")
	if err != nil {
		return false
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return err == nil && string(b) == "grafana"
}

func (p *phone) choose(t *testing.T, dir string, gateways ...string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, GatewaysFile), []byte(gatewaysJSON(gateways...)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := p.core.Reload(); err != nil {
		t.Fatal(err)
	}
}

func never(t *testing.T, d time.Duration, what string, bad func() bool) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if bad() {
			t.Fatal(what)
		}
	}
}

func TestPhoneThroughOwnGateway(t *testing.T) {
	if testing.Short() {
		t.Skip("runs a CometBFT anchor")
	}
	c := anchortest.New(t, anchorBin, 1)
	c.WaitHeight(0, 3)
	me := &author{t: t, c: c, key: anchortest.Key(t, "me"), era: op.EraRef{Counter: 1}}
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&me.key), Label: []byte("me"),
		Caps:      must(op.NewCaps(op.Cap{Action: op.ActEnrollOwn, Area: must(op.NewArea(op.AreaItem{Path: path("me"), Subtree: true}))}, op.Cap{Action: op.ActRouteOwn})),
		NodeLimit: 4, DeviceLimit: 4, FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &me.key))
	gen := writeGenesis(t, &c.G)

	mac := must(keys.Generate(rand.Reader))
	rawPhone := newKeys(t)
	ph := must(keys.Parse(rawPhone))
	owner := op.Owner{Personal: true, Subject: anchortest.Pub(&me.key).ID()}
	macRef, _ := me.issue(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: mac.NodePublic(), WireGuard: mac.WireGuardPublic(), Owner: owner, Name: []byte("mac"), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 2}}
	}, &mac.Node)
	me.issue(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: ph.NodePublic(), WireGuard: ph.WireGuardPublic(), Owner: owner, Name: []byte("phone"), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 3}}
	}, &ph.Node)
	pfx := func(s string) op.Prefix { return must(routes.ParsePrefix(s)) }
	me.issue(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: macRef, Prefixes: must(op.NewPrefixes(pfx("198.51.100.0/24")))}}
	})
	self := op.Tag{Kind: op.UserTag, Subject: owner.Subject}
	allow, allowedAt := me.issue(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: self, Destination: self,
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 3000, High: 3000})), Prefixes: must(op.NewPrefixes(pfx("198.51.100.0/25")))}}
	})

	r := startRelay(t, c, gen)
	at := r.Addr().(*net.UDPAddr).AddrPort()
	macV6 := netip.AddrFrom16(dataplane.Address(c.G.Params.NetworkPrefix, mac.NodePublic().Bytes))
	macV4 := netip.AddrFrom4([4]byte{100, 64, 0, 2})
	gw := startGateway(t, c, gen, mac, at, []netip.Addr{macV6, macV4, target, outside, noRoute})
	within(t, 60*time.Second, "the relay up", r.Up)
	within(t, 60*time.Second, "the gateway with the phone as its peer", func() bool { st := gw.Status(); return st.Fresh && st.Peers == 1 })

	px := newCounted(t, at)
	srv := must(keys.Generate(rand.Reader))
	b := makeBundle(t, &c.G, c.URL(0), []genesis.Key{c.G.Anchors[0].Freshness}, 2, [32]byte(c.BlockHash(0, 2)), srv.NodePublic(),
		netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), freePort(t)), "server.t1.writ.internal")
	b = withRelay(t, b, px.addr())
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(gatewaySettings), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &phone{t: t, addr: address(t, b, rawPhone)}
	phoneV4 := netip.AddrFrom4([4]byte{100, 64, 0, 3})
	var tn *netstack.Net
	core, err := start(dir, b, rawPhone, func(mtu int) (tun.Device, error) {
		td, n, err := netstack.CreateNetTUN([]netip.Addr{p.addr, phoneV4}, nil, mtu)
		tn = n
		return td, err
	}, conn.NewStdNetBind(), clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	p.core, p.net = core, tn
	t.Cleanup(core.Stop)
	defer func() {
		if t.Failed() {
			t.Logf("gateway %+v; phone %+v; relay frames %d, other %d", gw.Status(), core.Status(), px.data.Load(), px.hello.Load())
		}
	}()
	macID := mac.NodePublic().ID()
	macHex := hex.EncodeToString(macID[:])

	within(t, 30*time.Second, "the phone fresh with the Allow", func() bool {
		st := core.Status()
		return st.Fresh && st.Up && st.Height >= uint64(allowedAt) && st.IPv4 == phoneV4.String() && len(st.Gateways) == 1
	})
	st := core.Status()
	if g := st.Gateways[0]; g.Gateway != macHex || g.On || g.Blocked != "" || len(g.Prefixes) != 1 || g.Prefixes[0].Prefix != "198.51.100.0/24" || g.Prefixes[0].State != "in force" ||
		!strings.HasPrefix(g.Name, "mac.") || len(st.Routes) != 0 || st.Registered || st.Relay != px.addr().String() {
		t.Fatalf("before a choice: %+v", st)
	}
	never(t, 2*time.Second, "a gateway reached without a choice", func() bool { return p.reach(target, 300*time.Millisecond) })
	if n, m := px.data.Load(), px.hello.Load(); n != 0 || m != 0 {
		t.Fatalf("the phone sent %d relay frames and %d other datagrams to the relay without a choice", n, m)
	}

	p.choose(t, dir, macHex)
	if st := core.Status(); len(st.Routes) != 1 || st.Routes[0].Prefix != "198.51.100.0/24" || !st.Gateways[0].On {
		t.Fatalf("the routes right after the reload: %+v", st)
	}
	took := within(t, 15*time.Second, "the host behind the gateway", func() bool { return p.reach(target, 500*time.Millisecond) })
	t.Logf("the host behind the gateway reached %v after the choice", took)
	st = core.Status()
	if len(st.Routes) != 1 || st.Routes[0].State != "in force" || st.Routes[0].Gateway != macHex || !st.Registered || px.data.Load() == 0 {
		t.Fatalf("after the choice: %+v", st)
	}
	if p.reach(outside, time.Second) {
		t.Fatal("a host on the gateway's Route outside the Allow was reached")
	}
	if p.reach(macV4, time.Second) {
		t.Fatal("the gateway itself was reached through an Allow to the prefixes behind it")
	}

	more, _ := me.issue(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: macRef, Prefixes: must(op.NewPrefixes(pfx("203.0.113.0/24")))}}
	})
	within(t, ttl, "a prefix the gateway published later, without a new choice", func() bool {
		rs := core.Status().Routes
		return len(rs) == 2 && rs[1].Prefix == "203.0.113.0/24" && rs[1].State == "no Allow to the prefix"
	})
	if p.reach(noRoute, time.Second) || !p.reach(target, time.Second) {
		t.Fatal("a prefix without an Allow was reached, or the chosen one lost")
	}
	me.issue(op.KindRetract, func(b *op.Body) { b.Retract = op.Retract{Facts: must(op.NewFactRefs(more))} })
	within(t, ttl, "the retracted Route dropped", func() bool {
		st := core.Status()
		return len(st.Routes) == 1 && st.Routes[0].Prefix == "198.51.100.0/24" && len(st.Gateways[0].Prefixes) == 1
	})

	p.choose(t, dir)
	within(t, 5*time.Second, "the cut after the choice was removed", func() bool { return !p.reach(target, 300*time.Millisecond) })
	time.Sleep(time.Second)
	frames, others := px.data.Load(), px.hello.Load()
	never(t, 5*time.Second, "relay traffic without a choice", func() bool { return px.data.Load() != frames || px.hello.Load() != others })
	if core.Status().Registered {
		t.Fatal("registered without a choice")
	}

	p.choose(t, dir, macHex)
	within(t, 15*time.Second, "the host again", func() bool { return p.reach(target, 500*time.Millisecond) })
	_, retracted := me.issue(op.KindRetract, func(b *op.Body) { b.Retract = op.Retract{Facts: must(op.NewFactRefs(allow))} })
	took = within(t, ttl, "the cut after the Retract", func() bool { return !p.reach(target, 300*time.Millisecond) })
	t.Logf("the host was cut %v after the Retract was submitted", took)
	within(t, ttl, "the phone's state after the Retract", func() bool {
		st := core.Status()
		return st.Height >= uint64(retracted) && len(st.Routes) == 1 && st.Routes[0].State != "in force" && !st.Registered
	})
}
