package nodeplan

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/members"
	"github.com/crn4/writ/agent/reflex"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/internal/tmpbin"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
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
	if anchorBin, err = anchortest.Build(dir); err != nil {
		panic(err)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

type osClock struct{}

func (osClock) Seconds() (uint64, error)    { return clock.Seconds() }
func (osClock) Boot() (fresh.BootID, error) { return clock.Boot() }

type static map[[32]byte]netip.AddrPort

func (s static) Endpoint(key *[32]byte) (string, bool) {
	a, ok := s[*key]
	return a.String(), ok
}

var fp = fresh.RuleParams{TTL: 8, Eps: 12, Lag: 8, Window: 60, PPM: 100, Trust: 3600}

type agent struct {
	t      *testing.T
	c      *anchortest.Cluster
	dir    string
	node   sig.PrivateKey
	wg     *ecdh.PrivateKey
	port   uint16
	ends   static
	addr   netip.Addr
	net    *netstack.Net
	cancel context.CancelFunc
	done   chan error
	closer []func()
	admit  bool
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

func newAgent(t *testing.T, c *anchortest.Cluster, name string, ends static) *agent {
	wg, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := &agent{t: t, c: c, dir: t.TempDir(), node: anchortest.Key(t, name), wg: wg, port: freePort(t), ends: ends}
	a.addr = netip.AddrFrom16(dataplane.Address(c.G.Params.NetworkPrefix, anchortest.Pub(&a.node).Bytes))
	ends[a.pub()] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), a.port)
	if err := ledger.Init(filepath.Join(a.dir, "ledger"), &c.G); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a *agent) pub() [32]byte {
	var k [32]byte
	copy(k[:], a.wg.PublicKey().Bytes())
	return k
}

func (a *agent) start() {
	t, c := a.t, a.c
	l, err := ledger.Open(filepath.Join(a.dir, "ledger"), fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	var endpoints []gate.Entry
	var sources []follow.Through
	var tips []follow.Tip
	for i := range 4 {
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: c.TLS()}}
		endpoints = append(endpoints, gate.Entry{Name: c.URL(i), Endpoint: gate.NewHTTP(c.URL(i), &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{TLSClientConfig: c.TLS()}})})
		s, err := follow.NewHTTPBlocks(c.URL(i), hc, 5*time.Second, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		tip, err := follow.NewHTTPTip(c.URL(i), hc, 64<<10)
		if err != nil {
			t.Fatal(err)
		}
		sources, tips = append(sources, s), append(tips, tip)
	}
	var g *gate.Gate
	now := func() time.Time {
		if g == nil {
			return time.Now()
		}
		return g.Now()
	}
	p, err := follow.NewPinned(l, follow.Trust{Height: 2, Hash: [32]byte(c.BlockHash(0, 2))}, sources, now, time.Hour, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f := climber{p: p, tips: tips}
	g, err = gate.New(gate.Config{ChainID: []byte(anchortest.ChainID), Rule: fp, Timeout: 2 * time.Second, Drift: time.Minute,
		SavePath: filepath.Join(a.dir, "fresh")}, endpoints, p.HeaderCheck(5*time.Second), func(h uint64) ([]fresh.Signer, bool) {
		as, ok := l.AnchorsAfter(h)
		if !ok {
			return nil, false
		}
		return anchortls.Signers(l.State(), as)
	}, osClock{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	flt, err := filter.New(filter.Config{Capacity: 1024, PerPeer: 64, IdleTCP: time.Minute, IdleTCPClosed: time.Minute, IdleUDP: time.Minute, IdleICMP: time.Minute, Fragments: 64, FragPeer: 8, FragIdle: time.Second},
		func() int64 { return int64(time.Since(start)) })
	if err != nil {
		t.Fatal(err)
	}
	td, tnet, err := netstack.CreateNetTUN([]netip.Addr{a.addr}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	var key tunnel.Config
	copy(key.PrivateKey[:], a.wg.Bytes())
	key.ListenPort = a.port
	var bind conn.Bind = conn.NewStdNetBind()
	rb := reflex.NewBind(bind, 2048)
	if a.admit {
		bind = rb
	}
	tn, err := tunnel.New(td, bind, key, flt, a.ends, device.NewLogger(device.LogLevelSilent, ""))
	if err != nil {
		t.Fatal(err)
	}
	src, err := NewLedger(l, anchortest.Pub(&a.node).ID(), 5, noChoice{})
	if err != nil {
		t.Fatal(err)
	}
	var inst daemon.Tunnel[Plan] = Install{tn}
	var reg *members.Registry
	if a.admit {
		reg = admitting(t, a, g, rb, tn)
		src.SetMembers(reg)
		inst = dropping{Install{tn}, func() { reg.Drop(tn.Refused()) }}
	}
	d, err := daemon.New(daemon.Config{Tick: 300 * time.Millisecond, Sweep: 10 * time.Second, Step: 2 * time.Second},
		src, struct {
			climber
			*gate.Gate
		}{f, g}, inst, flt, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if reg != nil {
		d.SetAdmitter(reg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.net, a.cancel, a.done = tnet, cancel, make(chan error, 1)
	a.closer = []func(){tn.Close}
	go func() { a.done <- d.Run(ctx) }()
}

type climber struct {
	p    *follow.Pinned
	tips []follow.Tip
}

func (c climber) Step(ctx context.Context) (bool, error) {
	if st, err := c.p.Standing(); st == follow.Refused {
		return false, err
	}
	h, err := follow.Target(ctx, c.tips, 2*time.Second)
	if err != nil {
		return false, err
	}
	return c.p.Climb(ctx, h)
}

func (a *agent) stop() {
	a.halt()
	a.close()
}

func (a *agent) halt() {
	a.cancel()
	if err := <-a.done; err != context.Canceled {
		a.t.Fatalf("agent stopped with %v", err)
	}
}

func (a *agent) close() {
	for _, f := range a.closer {
		f()
	}
	a.closer = nil
}

func (a *agent) serve(port uint16) {
	l, err := a.net.ListenTCPAddrPort(netip.AddrPortFrom(a.addr, port))
	if err != nil {
		a.t.Fatal(err)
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

func (a *agent) dial(to *agent, port uint16, wait time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return a.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to.addr, port))
}

func echoes(c net.Conn) bool {
	msg := []byte("writ")
	c.SetDeadline(time.Now().Add(slow * 2 * time.Second))
	if _, err := c.Write(msg); err != nil {
		return false
	}
	got := make([]byte, len(msg))
	_, err := io.ReadFull(c, got)
	return err == nil && bytes.Equal(got, msg)
}

func (a *agent) reaches(to *agent, port uint16, wait time.Duration) bool {
	c, err := a.dial(to, port, wait)
	if err != nil {
		return false
	}
	defer c.Close()
	return echoes(c)
}

func broken(c net.Conn) bool {
	return !echoes(c) && !echoes(c)
}

func (a *agent) refused(to *agent, port uint16) bool {
	for range 2 {
		if a.reaches(to, port, time.Second) {
			return false
		}
		time.Sleep(300 * time.Millisecond)
	}
	return true
}

func within(t *testing.T, limit time.Duration, what string, ok func() bool) time.Duration {
	t.Helper()
	start := time.Now()
	for !ok() {
		if time.Since(start) > limit {
			t.Fatalf("%s: not within %v", what, limit)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return time.Since(start)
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

func (ad *admin) send(kind op.Kind, body func(*op.Body), signers ...*sig.PrivateKey) op.FactRef {
	ad.counter++
	o := op.Op{Author: anchortest.Pub(&ad.key).ID(), HasEra: true, Era: op.EraRef{Counter: 1}, Counter: ad.counter, Kind: kind}
	body(&o.Body)
	ad.c.Submit(0, ad.c.Sign(&o, false, append([]*sig.PrivateKey{&ad.key}, signers...)...))
	return op.FactRef{Author: o.Author, Counter: ad.counter}
}

func (ad *admin) enroll(a *agent, name string) {
	ad.send(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: anchortest.Pub(&a.node), WireGuard: a.pub(), Owner: op.Owner{Area: path("t1")}, Name: []byte(name),
			Tags: must(op.NewPaths(path("t1", name)))}
	}, &a.node)
}

func (ad *admin) allow(src, dst string, port uint16) op.FactRef {
	return ad.send(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", src)}, Destination: op.Tag{Path: path("t1", dst)},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: port, High: port})), Prefixes: must(op.NewPrefixes())}}
	})
}

func (ad *admin) retract(f op.FactRef) {
	ad.send(op.KindRetract, func(b *op.Body) {
		b.Retract = op.Retract{Facts: must(op.NewFactRefs(f))}
	})
}

func TestAgents(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	caps := must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))},
		op.Cap{Action: op.ActRule, Area: must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"), Caps: caps, NodeLimit: 3, DeviceLimit: 3,
		FactLimit: 20, Term: c.Time + 30*86400}
	c.Submit(0, c.Sign(&grant, true, &ad.key))

	ends := static{}
	srv, cli, other := newAgent(t, c, "srv", ends), newAgent(t, c, "cli", ends), newAgent(t, c, "other", ends)
	for _, a := range []*agent{srv, cli, other} {
		a.start()
		defer func() {
			if a.closer != nil {
				a.stop()
			}
		}()
	}
	for _, a := range []*agent{srv, cli, other} {
		a.serve(22)
	}
	ad.enroll(srv, "srv")
	ad.enroll(cli, "cli")
	ad.enroll(other, "other")
	allow := ad.allow("cli", "srv", 22)
	within(t, 60*time.Second, "permitted flow", func() bool { return cli.reaches(srv, 22, 2*time.Second) })
	if !other.refused(srv, 22) {
		t.Fatal("a node without an Allow reached the server")
	}
	if !srv.refused(cli, 22) {
		t.Fatal("a flow opened against its direction")
	}

	srv.halt()
	if !cli.refused(srv, 22) {
		t.Fatal("a stopped agent still has a tunnel")
	}
	srv.close()
	srv.start()
	srv.serve(22)
	within(t, 30*time.Second, "tunnel after a restart", func() bool { return cli.reaches(srv, 22, 2*time.Second) })

	held, err := cli.dial(srv, 22, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if !echoes(held) {
		t.Fatal("open flow broken")
	}
	ad.retract(allow)
	took := within(t, 10*time.Second, "revocation", func() bool { return broken(held) })
	t.Logf("revocation applied in %v after its block", took)
	if !cli.refused(srv, 22) {
		t.Fatal("a revoked flow reopened")
	}

	ad.allow("cli", "srv", 22)
	within(t, 30*time.Second, "flow allowed again", func() bool { return cli.reaches(srv, 22, 2*time.Second) })
	kept, err := cli.dial(srv, 22, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer kept.Close()
	c.Kill(2)
	c.Kill(3)
	halted := time.Now()
	within(t, time.Duration(fp.Eps+fp.Lag+fp.TTL+3)*time.Second, "stale without anchors", func() bool { return broken(kept) })
	if !cli.refused(srv, 22) {
		t.Fatal("a stale node opened a flow")
	}
	t.Logf("tunnels torn down %v after the halt (TTL %d s)", time.Since(halted), fp.TTL)
}
