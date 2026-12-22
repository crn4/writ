package run

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/netcfg"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/relayd"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/testwall"
	"github.com/crn4/writ/internal/tmpbin"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

var anchorBin string

const (
	childEnv = "WRIT_AGENT_TEST_CHILD"
	dialEnv  = "WRIT_AGENT_TEST_DIAL"
	endsEnv  = "WRIT_AGENT_TEST_ENDPOINTS"
	signWait = 15 * time.Second
)

func childAgent(path string) {
	cfg, err := config.Load(path)
	if err != nil {
		panic(err)
	}
	k, err := keys.Load(cfg.Keys())
	if err != nil {
		panic(err)
	}
	g, err := Genesis(cfg.Genesis)
	if err != nil {
		panic(err)
	}
	pub := k.NodePublic()
	addr := netip.AddrFrom16(dataplane.Address(g.Params.NetworkPrefix, pub.Bytes))
	td, tnet, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, 1280)
	if err != nil {
		panic(err)
	}
	a, err := Open(context.Background(), cfg, k, td, conn.NewStdNetBind(), slog.New(slog.DiscardHandler), nil, nil)
	if err != nil {
		panic(err)
	}
	self := &node{net: tnet, addr: addr}
	self.serve(22)
	if to := os.Getenv(dialEnv); to != "" {
		go self.report(a, netip.MustParseAddr(to))
	}
	if os.Getenv(endsEnv) != "" {
		go endpoints(a)
	}
	panic(a.Run(context.Background()))
}

func endpoints(a *Agent) {
	last := map[[32]byte]string{}
	handshake := map[[32]byte]time.Time{}
	for {
		stats, err := a.tun.Stats(nil)
		if err == nil {
			for _, s := range stats {
				if last[s.WireGuard] != s.Endpoint && s.Endpoint != "" {
					last[s.WireGuard] = s.Endpoint
					hs := int64(0)
					if h := handshake[s.WireGuard]; !h.IsZero() {
						hs = h.UnixNano()
					}
					fmt.Println("ep", time.Now().UnixNano(), s.Endpoint, hex.EncodeToString(s.WireGuard[:]), hs)
				}
				handshake[s.WireGuard] = s.Last
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (n *node) report(a *Agent, to netip.Addr) {
	peer := &node{addr: to}
	for {
		if n.reaches(peer, 22) {
			relayed := 0
			for _, p := range a.Public().Peers {
				if ip, err := netip.ParseAddr(p.IPv6); err == nil && ip == to && p.Relayed {
					relayed = 1
				}
			}
			fmt.Println("ok", time.Now().UnixNano(), relayed)
		}
		time.Sleep(samplePause)
	}
}

func TestMain(m *testing.M) {
	flag.Parse()
	if path := os.Getenv(childEnv); path != "" {
		childAgent(path)
	}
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

type fakeParent struct {
	udp     chan netip.AddrPort
	address []netip.Addr
}

func (p *fakeParent) Address(a netip.Addr) error {
	p.address = append(p.address, a)
	return nil
}

func (p *fakeParent) DNS() ([]*os.File, error) {
	u, t, err := netcfg.Listen(netip.MustParseAddr("127.0.0.1"), 0)
	if err != nil {
		return nil, err
	}
	sa, err := syscall.Getsockname(int(u.Fd()))
	if err != nil {
		return nil, err
	}
	p.udp <- netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(sa.(*syscall.SockaddrInet4).Port))
	return []*os.File{u, t}, nil
}

func (p *fakeParent) Resolver() (bool, error) { return false, nil }

func (n *node) resolve(name string, qtype uint16) (int, []byte) {
	n.t.Helper()
	var at netip.AddrPort
	select {
	case at = <-n.parent.udp:
		n.parent.udp <- at
	case <-time.After(30 * time.Second):
		n.t.Fatal("no DNS sockets asked for")
	}
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(at))
	if err != nil {
		n.t.Fatal(err)
	}
	defer c.Close()
	q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range strings.Split(name, ".") {
		q = append(q, byte(len(l)))
		q = append(q, l...)
	}
	q = append(q, 0, byte(qtype>>8), byte(qtype), 0, 1)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(q); err != nil {
		n.t.Fatal(err)
	}
	b := make([]byte, 512)
	m, err := c.Read(b)
	if err != nil || m < 12 {
		n.t.Fatalf("DNS: %v", err)
	}
	if b[7] == 0 {
		return int(b[3] & 0xf), nil
	}
	return int(b[3] & 0xf), b[m-16 : m]
}

type node struct {
	parent *fakeParent
	t      *testing.T
	cfg    config.Config
	keys   *keys.Keys
	addr   netip.Addr
	net    *netstack.Net
	cancel context.CancelFunc
	done   chan error
	log    slog.Handler
	agent  *Agent
	wall   *testwall.Stepping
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

func writeGenesis(t *testing.T, g *genesis.Genesis) string {
	b, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func newNode(t *testing.T, c *anchortest.Cluster, gen string) *node {
	k, err := keys.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sock, err := os.MkdirTemp("", "wa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sock) })
	cfg := config.Default()
	cfg.Dir, cfg.Genesis = t.TempDir(), gen
	for i := range c.TN.Anchors {
		cfg.Anchors = append(cfg.Anchors, config.Anchor{URL: c.URL(i), Reflect: strings.TrimPrefix(c.TN.Reflect(i), "udp://")})
	}
	cfg.Light.TrustHeight, cfg.Light.TrustHash = 2, hex.EncodeToString(c.BlockHash(0, 2))
	cfg.Light.ClockDrift = config.Duration(60 * time.Second)
	cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(12*time.Second), config.Duration(2*time.Second)
	cfg.Freshness.Lag = config.Duration(8 * time.Second)
	cfg.Light.ClockDrift = config.Duration(60 * time.Second)
	cfg.Filter.Capacity, cfg.Filter.PerPeer = 1024, 64
	cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
	cfg.Tunnel.ListenPort = freePort(t)
	cfg.Endpoints.Interval, cfg.Endpoints.Discover, cfg.Endpoints.Loopback = config.Duration(time.Second), false, true
	cfg.Control.Socket = filepath.Join(sock, "s")
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	pub := k.NodePublic()
	return &node{t: t, cfg: cfg, keys: k, addr: netip.AddrFrom16(dataplane.Address(c.G.Params.NetworkPrefix, pub.Bytes)),
		parent: &fakeParent{udp: make(chan netip.AddrPort, 1)}}
}

func (n *node) start() {
	td, tnet, err := netstack.CreateNetTUN([]netip.Addr{n.addr}, nil, 1280)
	if err != nil {
		n.t.Fatal(err)
	}
	n.wall = n.wall.Renew()
	a, err := open(context.Background(), n.cfg, n.keys, td, conn.NewStdNetBind(), slog.New(cmp.Or(n.log, slog.Handler(slog.DiscardHandler))), n.parent, nil, n.wall.Clock())
	if err != nil {
		n.t.Fatal(err)
	}
	n.wall.Step(time.Duration(n.cfg.Light.StrandedPauseMax))
	ctx, cancel := context.WithCancel(context.Background())
	n.net, n.cancel, n.done, n.agent = tnet, cancel, make(chan error, 1), a
	go func() { n.done <- a.Run(ctx) }()
}

func (n *node) stop() {
	n.cancel()
	if err := <-n.done; !errors.Is(err, context.Canceled) {
		n.t.Fatalf("agent stopped with %v", err)
	}
}

func (n *node) status() control.Status {
	s, err := control.GetStatus(n.cfg.Control.Socket, 5*time.Second)
	if err != nil {
		n.t.Fatal(err)
	}
	return s
}

func (n *node) serve(port uint16) {
	l, err := n.net.ListenTCPAddrPort(netip.AddrPortFrom(n.addr, port))
	if err != nil {
		n.t.Fatal(err)
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
}

const dialTimeout, samplePause = 2 * time.Second, 500 * time.Millisecond

const sampleLag = dialTimeout + samplePause

func (n *node) reaches(to *node, port uint16) bool {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	defer cancel()
	c, err := n.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to.addr, port))
	if err != nil {
		return false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	msg := []byte("writ")
	if _, err := c.Write(msg); err != nil {
		return false
	}
	got := make([]byte, len(msg))
	_, err = io.ReadFull(c, got)
	return err == nil && bytes.Equal(got, msg)
}

func within(t *testing.T, limit time.Duration, what string, ok func() bool) {
	t.Helper()
	for start := time.Now(); !ok(); time.Sleep(200 * time.Millisecond) {
		if time.Since(start) > limit {
			t.Fatalf("%s: not within %v", what, limit)
		}
	}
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

type admin struct {
	c       *anchortest.Cluster
	key     sig.PrivateKey
	counter uint64
}

func (ad *admin) draft(kind op.Kind, body func(*op.Body)) (*draft.Draft, op.FactRef) {
	ad.counter++
	o := op.Op{ChainID: []byte(anchortest.ChainID), NotAfter: uint64(time.Now().Unix()) + params.Day, Author: anchortest.Pub(&ad.key).ID(),
		HasEra: true, Era: op.EraRef{Counter: 1}, Counter: ad.counter, Kind: kind}
	body(&o.Body)
	lim := params.Default().Limits
	d, err := draft.New(&o, op.KeyID{}, &lim)
	if err != nil {
		ad.c.T.Fatal(err)
	}
	if _, err := d.Sign(&ad.key, rand.Reader); err != nil {
		ad.c.T.Fatal(err)
	}
	return d, op.FactRef{Author: o.Author, Counter: ad.counter}
}

func submit(c *anchortest.Cluster, b []byte) {
	c.T.Helper()
	lim := params.Default().Limits
	d, err := draft.Decode(b, &lim)
	if err != nil {
		c.T.Fatal(err)
	}
	env, err := d.AppendEnvelope(nil, 1)
	if err != nil {
		c.T.Fatal(err)
	}
	c.Submit(0, env)
}

func enrollDraft(ad *admin, n *node, name string) (*draft.Draft, op.FactRef) {
	return ad.draft(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.keys.NodePublic(), WireGuard: n.keys.WireGuardPublic(), Owner: op.Owner{Area: path("t1")}, Name: []byte(name),
			Tags: must(op.NewPaths(path("t1", name)))}
	})
}

func TestAgentFromConfig(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))

	gen := writeGenesis(t, &c.G)
	srv, cli := newNode(t, c, gen), newNode(t, c, gen)
	srv.start()
	defer func() {
		if srv.cancel != nil {
			srv.stop()
		}
	}()
	cli.start()
	defer cli.stop()
	within(t, 60*time.Second, "fresh", func() bool { return srv.status().Fresh && cli.status().Fresh })
	if st := srv.status(); st.Up || st.Node == "" {
		t.Fatalf("an unenrolled node is up: %+v", st)
	}

	srvEnroll, srvRef := enrollDraft(ad, srv, "srv")
	cliEnroll, _ := enrollDraft(ad, cli, "cli")
	if _, err := control.Sign(srv.cfg.Control.Socket, cliEnroll.Append(nil), signWait); !errors.Is(err, control.ErrFailed) {
		t.Fatalf("signed another node's Enroll: %v", err)
	}
	allow, _ := ad.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	stolen, _ := ad.draft(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: srv.keys.NodePublic(), WireGuard: cli.keys.WireGuardPublic(), Owner: op.Owner{Area: path("t1")}, Name: []byte("srv"),
			Tags: must(op.NewPaths(path("t1", "srv")))}
	})
	ad.counter--
	if _, err := control.Sign(srv.cfg.Control.Socket, stolen.Append(nil), signWait); !errors.Is(err, control.ErrFailed) {
		t.Fatalf("signed its Enroll with another WireGuard key: %v", err)
	}
	asNode := op.Op{ChainID: []byte(anchortest.ChainID), NotAfter: uint64(time.Now().Unix()) + params.Day, Author: srv.keys.NodePublic().ID(),
		Counter: 1, Kind: op.KindAssert}
	asNode.Body.Assert = op.Assert{Fact: op.Fact{Kind: op.FactTag, Node: srvRef, Tag: path("t1", "x")}}
	lim0 := params.Default().Limits
	byNode, err := draft.New(&asNode, op.KeyID{}, &lim0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.Sign(srv.cfg.Control.Socket, byNode.Append(nil), signWait); !errors.Is(err, control.ErrFailed) {
		t.Fatalf("signed an Assert as the node: %v", err)
	}
	foreign := *srvEnroll
	foreign.Op.ChainID = []byte("another")
	lim := params.Default().Limits
	foreignDraft, err := draft.New(&foreign.Op, op.KeyID{}, &lim)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := control.Sign(srv.cfg.Control.Socket, foreignDraft.Append(nil), signWait); !errors.Is(err, control.ErrFailed) {
		t.Fatalf("signed an Enroll of another chain: %v", err)
	}
	if _, err := control.Sign(srv.cfg.Control.Socket, allow.Append(nil), signWait); !errors.Is(err, control.ErrFailed) {
		t.Fatalf("signed an Allow: %v", err)
	}
	for _, e := range []struct {
		n *node
		d *draft.Draft
	}{{srv, srvEnroll}, {cli, cliEnroll}} {
		b, err := control.Sign(e.n.cfg.Control.Socket, e.d.Append(nil), signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, b)
	}
	submit(c, allow.Append(nil))
	srv.serve(22)
	within(t, 60*time.Second, "permitted flow", func() bool { return cli.reaches(srv, 22) })
	if st := srv.status(); !st.Up || st.Peers != 1 || st.DNS != "not integrated" {
		t.Fatalf("server status %+v", st)
	}
	within(t, 30*time.Second, "a handshake in the public status", func() bool {
		p := srv.agent.Public()
		return len(p.Peers) == 1 && p.Peers[0].Handshake > 0
	})
	if p := srv.agent.Public(); p.Network != "writ" || p.Name != "srv.t1.writ.internal" || p.IPv6 != srv.addr.String() || !p.Fresh || p.FreshLeft <= 0 ||
		p.LastRound == 0 || !p.RoundOK || !p.Up || p.Height == 0 || p.DNS != "not integrated" || p.Peers[0].Name != "cli.t1.writ.internal" ||
		p.Peers[0].IPv6 != cli.addr.String() || p.Peers[0].Relayed {
		t.Fatalf("public status %+v", p)
	}
	for _, q := range []struct {
		name  string
		qtype uint16
		rcode int
		addr  netip.Addr
	}{
		{"srv.t1.writ.internal", 28, 0, srv.addr},
		{"cli.t1.writ.internal", 28, 0, cli.addr},
		{"srv.t1.writ.internal", 1, 0, netip.Addr{}},
		{"other.t1.writ.internal", 28, 3, netip.Addr{}},
		{"example.com", 28, 5, netip.Addr{}},
	} {
		rcode, addr := cli.resolve(q.name, q.qtype)
		if rcode != q.rcode || q.addr.IsValid() && string(addr) != string(q.addr.AsSlice()) || !q.addr.IsValid() && addr != nil {
			t.Fatalf("%s: rcode %d, %x", q.name, rcode, addr)
		}
	}
	if len(cli.parent.address) != 1 || cli.parent.address[0] != cli.addr {
		t.Fatalf("addresses asked for: %v", cli.parent.address)
	}
	if _, err := control.Sign(srv.cfg.Control.Socket, srvEnroll.Append(nil), signWait); !errors.Is(err, control.ErrFailed) {
		t.Fatalf("signed a second Enroll of an enrolled key: %v", err)
	}

	retire := func(signer *node, target op.FactRef) []byte {
		o := op.Op{ChainID: []byte(anchortest.ChainID), NotAfter: uint64(time.Now().Unix()) + params.Day, Author: signer.keys.NodePublic().ID(),
			Counter: 1, Kind: op.KindRetire}
		o.Body.Retire = op.Retire{Node: target}
		lim := params.Default().Limits
		d, err := draft.New(&o, op.KeyID{}, &lim)
		if err != nil {
			t.Fatal(err)
		}
		return d.Append(nil)
	}
	if _, err := control.Sign(cli.cfg.Control.Socket, retire(cli, srvRef), signWait); !errors.Is(err, control.ErrFailed) {
		t.Fatalf("signed a Retire of another node: %v", err)
	}
	b, err := control.Sign(srv.cfg.Control.Socket, retire(srv, srvRef), signWait)
	if err != nil {
		t.Fatal(err)
	}
	submit(c, b)
	within(t, 30*time.Second, "retired node down", func() bool { return !srv.status().Up })
	within(t, 30*time.Second, "a retired node's name gone", func() bool { r, _ := cli.resolve("srv.t1.writ.internal", 28); return r == 3 })
	if cli.reaches(srv, 22) {
		t.Fatal("a retired node still serves")
	}
	srv.stop()
	srv.cancel = nil

	other := c.G
	other.ChainID = "another"
	srv.cfg.Genesis = writeGenesis(t, &other)
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if _, err := Open(stopped, srv.cfg, srv.keys, nil, nil, slog.New(slog.DiscardHandler), nil, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("an agent started with a stopped context: %v", err)
	}
	if _, err := Open(context.Background(), srv.cfg, srv.keys, nil, nil, slog.New(slog.DiscardHandler), nil, nil); !errors.Is(err, ErrGenesis) {
		t.Fatalf("a ledger of another genesis opened: %v", err)
	}
}

func TestOneAnchor(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 1)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))

	gen := writeGenesis(t, &c.G)
	srv, cli := newNode(t, c, gen), newNode(t, c, gen)
	if len(srv.cfg.Anchors) != 1 {
		t.Fatalf("%d anchors in the config", len(srv.cfg.Anchors))
	}
	srv.start()
	defer srv.stop()
	cli.start()
	defer cli.stop()
	within(t, 60*time.Second, "fresh with one anchor", func() bool { return srv.status().Fresh && cli.status().Fresh })
	for _, e := range []struct {
		n    *node
		name string
	}{{srv, "srv"}, {cli, "cli"}} {
		d, _ := enrollDraft(ad, e.n, e.name)
		b, err := control.Sign(e.n.cfg.Control.Socket, d.Append(nil), signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, b)
	}
	allow, _ := ad.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	submit(c, allow.Append(nil))
	srv.serve(22)
	within(t, 60*time.Second, "permitted flow", func() bool { return cli.reaches(srv, 22) })

	ttl := time.Duration(cli.cfg.Freshness.TTL)
	revoke := op.Op{Counter: 2, Kind: op.KindRevokeSubject}
	revoke.Body.RevokeSubject = op.RevokeSubject{Subject: anchortest.Pub(&ad.key).ID()}
	c.Submit(0, c.Sign(&revoke, true))
	start := time.Now()
	within(t, ttl, "the revocation cuts the flow", func() bool { return !cli.reaches(srv, 22) && !srv.status().Up })
	t.Logf("revoked in %v (TTL %v)", time.Since(start), ttl)

	c.Kill(0)
	within(t, ttl+time.Second, "stale within TTL without its anchor", func() bool { return !srv.status().Fresh && !cli.status().Fresh })
}

func TestNewAllowWithoutEndpointRound(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 1)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))

	gen := writeGenesis(t, &c.G)
	srv, srv2, cli := newNode(t, c, gen), newNode(t, c, gen), newNode(t, c, gen)
	gap := 10 * time.Second
	for _, n := range []*node{srv, srv2, cli} {
		n.cfg.Endpoints.Interval, n.cfg.Endpoints.Gap, n.cfg.Tunnel.Keepalive = config.Duration(time.Hour), config.Duration(time.Hour), 0
		if n == cli {
			n.cfg.Endpoints.Gap = config.Duration(gap)
		}
		if err := n.cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		n.start()
		defer n.stop()
	}
	within(t, 60*time.Second, "fresh", func() bool { return srv.status().Fresh && srv2.status().Fresh && cli.status().Fresh })
	for _, e := range []struct {
		n    *node
		name string
	}{{srv, "srv"}, {srv2, "srv2"}, {cli, "cli"}} {
		d, _ := enrollDraft(ad, e.n, e.name)
		b, err := control.Sign(e.n.cfg.Control.Socket, d.Append(nil), signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, b)
	}
	time.Sleep(time.Duration(cli.cfg.Endpoints.Switch) + gap + 3*time.Second)
	srv.serve(22)
	srv2.serve(22)
	if cli.reaches(srv, 22) || cli.reaches(srv2, 22) {
		t.Fatal("reached before any Allow")
	}
	allowTo := func(name string) []byte {
		d, _ := ad.draft(op.KindAssert, func(b *op.Body) {
			b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", name)},
				Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
		})
		return d.Append(nil)
	}
	submit(c, allowTo("srv"))
	start := time.Now()
	ph, back := cli.phases(srv, start), srv.phases(cli, start)
	within(t, gap/2, "a new peer's endpoint without the hourly round", func() bool { return cli.reaches(srv, 22) })
	ph.report(t, "a new peer after its Allow was committed", time.Since(start))
	back.report(t, "the same, on the peer", time.Since(start))
	submit(c, allowTo("srv2"))
	start = time.Now()
	ph = cli.phases(srv2, start)
	within(t, gap+5*time.Second, "a second new peer within the gap after the extra round", func() bool { return cli.reaches(srv2, 22) })
	ph.report(t, fmt.Sprintf("the second new peer (gap %v)", gap), time.Since(start))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var asked atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			asked.Add(1)
			conn.Close()
		}
	}()
	r := *cli.agent.chain.Roster()
	r.Entries = append(slices.Clone(r.Entries), roster.Entry{URL: "https://" + ln.Addr().String()})
	cli.agent.useRoster(&r)
	within(t, gap+5*time.Second, "a round to an anchor of a new list without the hourly round", func() bool { return asked.Load() > 0 })
}

func TestKilledAgentLeavesNoTunnel(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))

	gen := writeGenesis(t, &c.G)
	srv, cli := newNode(t, c, gen), newNode(t, c, gen)
	if err := os.MkdirAll(srv.cfg.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(srv.cfg.Keys(), srv.keys); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(srv.cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	child := exec.Command(os.Args[0], "-test.run", "^$")
	child.Env = append(os.Environ(), childEnv+"="+cfgPath)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	cli.start()
	defer cli.stop()
	within(t, 60*time.Second, "child agent fresh", func() bool {
		s, err := control.GetStatus(srv.cfg.Control.Socket, time.Second)
		return err == nil && s.Fresh
	})

	srvEnroll, _ := enrollDraft(ad, srv, "srv")
	cliEnroll, _ := enrollDraft(ad, cli, "cli")
	allow, _ := ad.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	for _, e := range []struct {
		n *node
		d *draft.Draft
	}{{srv, srvEnroll}, {cli, cliEnroll}} {
		b, err := control.Sign(e.n.cfg.Control.Socket, e.d.Append(nil), signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, b)
	}
	submit(c, allow.Append(nil))
	within(t, 60*time.Second, "flow to the child agent", func() bool { return cli.reaches(srv, 22) })
	if err := child.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	child.Wait()
	for range 2 {
		if cli.reaches(srv, 22) {
			t.Fatal("a killed agent still has a tunnel")
		}
	}
}

func startRelay(t *testing.T, c *anchortest.Cluster, gen, host string) netip.AddrPort {
	t.Helper()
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
	cfg.Relay.Listen = host + ":0"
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
	within(t, 60*time.Second, "relay up", r.Up)
	return r.Addr().(*net.UDPAddr).AddrPort()
}

func TestAgentsThroughRelay(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	gen := writeGenesis(t, &c.G)
	via := startRelay(t, c, gen, "127.0.0.1")
	var ifcs atomic.Pointer[[]reach.Interface]
	ifcs.Store(&[]reach.Interface{})
	prev := listInterfaces
	listInterfaces = func() ([]reach.Interface, error) { return *ifcs.Load(), nil }
	t.Cleanup(func() { listInterfaces = prev })
	srv, cli := newNode(t, c, gen), newNode(t, c, gen)
	for _, n := range []*node{srv, cli} {
		for i := range n.cfg.Anchors {
			n.cfg.Anchors[i].Reflect = ""
		}
		n.cfg.Anchors[0].Relay = via.String()
		n.cfg.Endpoints.Advertise, n.cfg.Endpoints.Discover = nil, false
	}
	srv.cfg.Endpoints.Discover = true
	cli.cfg.Endpoints.Direct = config.Duration(time.Hour)
	srv.start()
	defer srv.stop()
	cli.start()
	defer cli.stop()
	within(t, 60*time.Second, "fresh", func() bool { return srv.status().Fresh && cli.status().Fresh })
	srvEnroll, _ := enrollDraft(ad, srv, "srv")
	cliEnroll, _ := enrollDraft(ad, cli, "cli")
	allow, _ := ad.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	for _, e := range []struct {
		n *node
		d *draft.Draft
	}{{srv, srvEnroll}, {cli, cliEnroll}} {
		b, err := control.Sign(e.n.cfg.Control.Socket, e.d.Append(nil), signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, b)
	}
	submit(c, allow.Append(nil))
	srv.serve(22)
	within(t, 60*time.Second, "flow through the relay", func() bool { return cli.reaches(srv, 22) })
	relayed := func() bool {
		for _, p := range cli.agent.Public().Peers {
			if p.IPv6 == srv.addr.String() {
				return p.Relayed
			}
		}
		t.Fatal("the server is not among the client's peers")
		return false
	}
	if !relayed() {
		t.Fatal("the client reached the server without its address")
	}
	settled := func(n *node) bool {
		st, err := n.agent.tun.Stats(nil)
		if err != nil || len(st) == 0 {
			return false
		}
		for _, x := range st {
			if x.Last.IsZero() || time.Since(x.Last) <= device.RekeyTimeout+time.Second {
				return false
			}
		}
		return true
	}
	within(t, 30*time.Second, "both sides past the rekey timeout since their last handshake", func() bool { return settled(cli) && settled(srv) })
	ifcs.Store(&[]reach.Interface{{Name: "en7", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}})
	within(t, 40*time.Second, "a direct path as soon as the server's address is learned", func() bool { return !relayed() })
	within(t, 30*time.Second, "flow on the direct path", func() bool { return cli.reaches(srv, 22) && !relayed() })
}
