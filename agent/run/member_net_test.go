package run

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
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
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/member"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/internal/testwall"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type logged struct {
	mu    sync.Mutex
	lines []string
}

func (l *logged) Enabled(context.Context, slog.Level) bool { return true }

func (l *logged) Handle(_ context.Context, r slog.Record) error {
	line := r.Message
	r.Attrs(func(a slog.Attr) bool {
		line += " " + a.Key + "=" + a.Value.String()
		return true
	})
	l.mu.Lock()
	l.lines = append(l.lines, line)
	l.mu.Unlock()
	return nil
}

func (l *logged) WithAttrs([]slog.Attr) slog.Handler { return l }
func (l *logged) WithGroup(string) slog.Handler      { return l }

func (l *logged) has(parts ...string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.ContainsFunc(l.lines, func(line string) bool {
		for _, p := range parts {
			if !strings.Contains(line, p) {
				return false
			}
		}
		return true
	})
}

type poolMember struct {
	t      *testing.T
	keys   *keys.Keys
	d      delegation.Delegation
	cfg    config.Config
	addr   netip.Addr
	net    *netstack.Net
	port   uint16
	member *Member
	cancel context.CancelFunc
	done   chan error
	wall   *testwall.Stepping
}

func newPoolMember(t *testing.T, c *anchortest.Cluster, gen string, pool *sig.PrivateKey, life time.Duration) *poolMember {
	k, err := keys.Generate(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := c.Height(0)
	m := &poolMember{t: t, keys: k}
	m.d = delegation.Delegation{ChainID: []byte(anchortest.ChainID), Pool: anchortest.Pub(pool), Member: k.NodePublic(), WireGuard: k.WireGuardPublic(),
		NotAfter: uint64(time.Now().Add(life).Unix()), TrustHeight: uint64(h), Label: []byte("netstack job")}
	copy(m.d.TrustHash[:], c.BlockHash(0, h))
	if err := m.d.Sign(pool, rand.Reader); err != nil {
		t.Fatal(err)
	}
	sock, err := os.MkdirTemp("", "wm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sock) })
	cfg := config.Default()
	cfg.Dir, cfg.Genesis = t.TempDir(), gen
	for i := range 4 {
		cfg.Anchors = append(cfg.Anchors, config.Anchor{URL: c.URL(i)})
	}
	cfg.Light.ClockDrift = config.Duration(60 * time.Second)
	cfg.Freshness.TTL, cfg.Freshness.Slack, cfg.Freshness.Timeout = config.Duration(8*time.Second), config.Duration(12*time.Second), config.Duration(2*time.Second)
	cfg.Freshness.Lag = config.Duration(8 * time.Second)
	cfg.Filter.Capacity, cfg.Filter.PerPeer = 1024, 64
	cfg.Loop.Tick, cfg.Loop.Step = config.Duration(300*time.Millisecond), config.Duration(2*time.Second)
	m.port = freePort(t)
	cfg.Tunnel.ListenPort, cfg.Tunnel.Keepalive = m.port, config.Duration(time.Second)
	cfg.Endpoints.Discover, cfg.Endpoints.Loopback = false, true
	cfg.Control.Socket = filepath.Join(sock, "s")
	cfg.DNS.Enabled = false
	cfg.Member.Retry, cfg.Member.RetryMax, cfg.Member.Timeout = config.Duration(300*time.Millisecond), config.Duration(2*time.Second), config.Duration(time.Second)
	cfg.Member.Directory, cfg.Member.Leave = config.Duration(2*time.Second), config.Duration(2*time.Second)
	m.cfg = cfg
	m.addr = netip.AddrFrom16(dataplane.MemberAddress(c.G.Params.NetworkPrefix, m.d.Pool.Bytes, m.d.Member.Bytes))
	return m
}

func (m *poolMember) start() {
	td, tnet, err := netstack.CreateNetTUN([]netip.Addr{m.addr}, nil, 1280)
	if err != nil {
		m.t.Fatal(err)
	}
	stopped, stop := context.WithCancel(context.Background())
	stop()
	if _, err := OpenMember(stopped, m.cfg, m.keys, &m.d, td, conn.NewStdNetBind(), slog.New(slog.DiscardHandler), nil); !errors.Is(err, context.Canceled) {
		m.t.Fatalf("a member started with a stopped context: %v", err)
	}
	m.wall = m.wall.Renew()
	a, err := openMember(context.Background(), m.cfg, m.keys, &m.d, td, conn.NewStdNetBind(), slog.New(slog.DiscardHandler), nil, m.wall.Clock())
	if err != nil {
		m.t.Fatal(err)
	}
	m.wall.Step(time.Duration(m.cfg.Light.StrandedPauseMax))
	if a.Address() != m.addr {
		m.t.Fatalf("member address %v, want %v", a.Address(), m.addr)
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.net, m.member, m.cancel, m.done = tnet, a, cancel, make(chan error, 1)
	go func() { m.done <- a.Run(ctx) }()
}

func (m *poolMember) reaches(to *node, port uint16) bool {
	n := &node{t: m.t, net: m.net, addr: m.addr}
	return n.reaches(to, port)
}

func (m *poolMember) serve(port uint16) {
	(&node{t: m.t, net: m.net, addr: m.addr}).serve(port)
}

func (m *poolMember) introduce(to uint16) []byte {
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		m.t.Fatal(err)
	}
	defer u.Close()
	at := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), to)
	ask := func(msg []byte, kind intro.Type) []byte {
		buf := make([]byte, 1024)
		for range 6 {
			u.WriteToUDPAddrPort(msg, at)
			u.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			if n, _, err := u.ReadFromUDPAddrPort(buf); err == nil && intro.Kind(buf[:n]) == kind {
				return buf[:n]
			}
		}
		return nil
	}
	n, id := intro.Nonce{9}, m.d.Member.ID()
	reply := ask(intro.AppendHello(nil, &n, &id), intro.Cookie)
	_, _, cookie, ok := intro.ParseCookie(reply)
	if !ok {
		return nil
	}
	var nonce intro.Nonce
	rand.Read(nonce[:])
	in, err := intro.AppendIntroduce(nil, &cookie, &nonce, &m.d, &m.keys.Node, rand.Reader)
	if err != nil {
		m.t.Fatal(err)
	}
	return ask(in, intro.Ack)
}

func TestPoolMemberMode(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps:      must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area}, op.Cap{Action: op.ActPool, Area: area})),
		NodeLimit: 4, DeviceLimit: 4, FactLimit: 20, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	gen := writeGenesis(t, &c.G)
	srv := newNode(t, c, gen)
	nodeLog := &logged{}
	srv.log = nodeLog
	srv.start()
	defer srv.stop()
	within(t, 60*time.Second, "fresh", func() bool { return srv.status().Fresh })
	enroll, _ := enrollDraft(ad, srv, "srv")
	b, err := control.Sign(srv.cfg.Control.Socket, enroll.Append(nil), signWait)
	if err != nil {
		t.Fatal(err)
	}
	submit(c, b)
	pool := anchortest.Key(t, "ci")
	pd, poolRef := ad.draft(op.KindPool, func(b *op.Body) {
		b.Pool = op.Pool{Key: anchortest.Pub(&pool), Tags: must(op.NewPaths(path("t1", "ci"))), Owner: path("t1"), MemberLimit: 2}
	})
	if _, err := pd.Sign(&pool, rand.Reader); err != nil {
		t.Fatal(err)
	}
	submit(c, pd.Append(nil))
	allow, _ := ad.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "ci")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	submit(c, allow.Append(nil))
	srv.serve(22)
	srv.serve(80)
	within(t, 30*time.Second, "the node up", func() bool { return srv.status().Up })

	m := newPoolMember(t, c, gen, &pool, 10*time.Minute)
	m.start()
	within(t, 60*time.Second, "the member's permitted flow", func() bool { return m.reaches(srv, 22) })
	if !nodeLog.has("pool member accepted", "netstack job") {
		t.Fatal("the node did not log the member")
	}
	if m.reaches(srv, 80) {
		t.Fatal("the member reached a port its pool is not allowed")
	}
	m.serve(22)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	if conn, err := srv.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(m.addr, 22)); err == nil {
		conn.Close()
		cancel()
		t.Fatal("the node opened a flow to a member")
	}
	cancel()
	probe := &poolMember{t: t, keys: m.keys, d: m.d}
	if probe.introduce(m.port) != nil {
		t.Fatal("a member answered an introduction")
	}

	m.cancel()
	if err := <-m.done; !errors.Is(err, context.Canceled) {
		t.Fatalf("the member stopped with %v", err)
	}
	within(t, 3*time.Second, "removal on leave", func() bool {
		return nodeLog.has("pool member removed", "reason=left", hex.EncodeToString(func() []byte { id := m.d.Member.ID(); return id[:] }()))
	})
	if probe.introduce(srv.cfg.Tunnel.ListenPort) != nil {
		t.Fatal("a member that left was admitted again with its delegation")
	}

	short := newPoolMember(t, c, gen, &pool, 25*time.Second)
	short.start()
	within(t, 20*time.Second, "the short member's flow", func() bool { return short.reaches(srv, 22) })
	select {
	case err := <-short.done:
		if err != nil {
			t.Fatalf("the short member stopped with %v", err)
		}
	case <-time.After(time.Until(time.Unix(int64(short.d.NotAfter), 0)) + 15*time.Second):
		t.Fatal("the member kept running past its NotAfter")
	}
	short.cancel()
	if chainAt, wall := short.member.chain.Gate.Now(), time.Now(); max(chainAt.Unix(), wall.Unix()) < int64(short.d.NotAfter) {
		t.Fatalf("the member stopped before its NotAfter %d by both its clocks: the chain's %v, the wall's %v", short.d.NotAfter, chainAt, wall)
	}

	last := newPoolMember(t, c, gen, &pool, 10*time.Minute)
	last.start()
	defer last.cancel()
	within(t, 60*time.Second, "the last member's flow", func() bool { return last.reaches(srv, 22) })
	retire, _ := ad.draft(op.KindRetire, func(b *op.Body) { b.Retire = op.Retire{Node: poolRef} })
	submit(c, retire.Append(nil))
	select {
	case err := <-last.done:
		if !errors.Is(err, ErrMemberEnded) || !errors.Is(err, member.ErrRetired) {
			t.Fatalf("the member of a retired pool stopped with %v", err)
		}
	case <-time.After(60 * time.Second):
		t.Fatal("the member of a retired pool kept running")
	}
	within(t, 10*time.Second, "removal of the member of a retired pool", func() bool {
		return nodeLog.has("pool member removed", hex.EncodeToString(func() []byte { id := last.d.Member.ID(); return id[:] }()))
	})
}
