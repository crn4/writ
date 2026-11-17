package daemon

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/agent/members"
	"github.com/crn4/writ/agent/reflex"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type dropping struct {
	Install
	after func()
}

func (t dropping) Apply(v Plan) (int, error) {
	n, err := t.Install.Apply(v)
	if err == nil {
		t.after()
	}
	return n, err
}

func admitting(t *testing.T, a *agent, g *gate.Gate, rb *reflex.Bind, tn *tunnel.Tunnel) *members.Registry {
	t.Helper()
	var stats []tunnel.Stat
	reg, err := members.New(members.Config{MaxMembers: 4, Deny: 64, Queue: 4, Idle: 3 * time.Minute}, members.Deps{Now: g.Now, Wall: time.Now, Node: &a.node,
		Receive: rb.Receiving,
		Send: func(to netip.AddrPort, b []byte) {
			if ep, err := rb.ParseEndpoint(to.String()); err == nil {
				rb.Send([][]byte{b}, ep)
			}
		},
		Activity: func(dst []members.Activity) []members.Activity {
			stats, _ = tn.MemberStats(stats[:0])
			for _, s := range stats {
				dst = append(dst, members.Activity{WireGuard: s.WireGuard, Last: s.Last})
			}
			return dst
		}, Log: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	if err := rb.Admit(&reflex.Admission{Queue: reg.Queue(), Notify: reg.Notify, Rotate: time.Minute, CookieRate: 20, IntroduceRate: 20,
		Buckets: 64, SourceFloor: 1, QueueShare: 2}); err != nil {
		t.Fatal(err)
	}
	return reg
}

type poolMember struct {
	t    *testing.T
	key  sig.PrivateKey
	wg   *ecdh.PrivateKey
	d    delegation.Delegation
	addr netip.Addr
	net  *netstack.Net
	dev  *device.Device
	udp  *net.UDPConn
}

func newPoolMember(t *testing.T, c *anchortest.Cluster, pool *sig.PrivateKey, life time.Duration) *poolMember {
	t.Helper()
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	wg, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := &poolMember{t: t, key: k, wg: wg}
	kp := k.Public()
	m.d = delegation.Delegation{ChainID: []byte(anchortest.ChainID), Pool: anchortest.Pub(pool), Member: must(op.NewPubKey(sig.Ed25519, kp.AppendBytes(nil))),
		NotAfter: uint64(time.Now().Add(life).Unix()), TrustHeight: 1, Label: []byte("netstack job")}
	copy(m.d.WireGuard[:], wg.PublicKey().Bytes())
	if err := m.d.Sign(pool, rand.Reader); err != nil {
		t.Fatal(err)
	}
	m.addr = netip.AddrFrom16(dataplane.MemberAddress(c.G.Params.NetworkPrefix, m.d.Pool.Bytes, m.d.Member.Bytes))
	if m.udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.udp.Close() })
	return m
}

func (m *poolMember) ask(to netip.AddrPort, msg []byte, kind intro.Type) []byte {
	m.t.Helper()
	buf := make([]byte, 1024)
	for range 10 {
		m.udp.WriteToUDPAddrPort(msg, to)
		m.udp.SetReadDeadline(time.Now().Add(slow * 500 * time.Millisecond))
		n, _, err := m.udp.ReadFromUDPAddrPort(buf)
		if err == nil && intro.Kind(buf[:n]) == kind {
			return append([]byte(nil), buf[:n]...)
		}
	}
	return nil
}

func (m *poolMember) introduce(to *agent) ([]byte, intro.MAC, intro.Nonce) {
	m.t.Helper()
	at := netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), to.port)
	n, id := intro.Nonce{1}, m.d.Member.ID()
	reply := m.ask(at, intro.AppendHello(nil, &n, &id), intro.Cookie)
	_, _, cookie, ok := intro.ParseCookie(reply)
	var nonce intro.Nonce
	if !ok {
		return nil, cookie, nonce
	}
	rand.Read(nonce[:])
	in, err := intro.AppendIntroduce(nil, &cookie, &nonce, &m.d, &m.key, rand.Reader)
	if err != nil {
		m.t.Fatal(err)
	}
	return m.ask(at, in, intro.Ack), cookie, nonce
}

func (m *poolMember) up(to *agent) {
	m.t.Helper()
	td, tnet, err := netstack.CreateNetTUN([]netip.Addr{m.addr}, nil, 1280)
	if err != nil {
		m.t.Fatal(err)
	}
	m.net = tnet
	m.dev = device.NewDevice(td, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	m.t.Cleanup(m.dev.Close)
	peer := to.pub()
	cfg := "private_key=" + hex.EncodeToString(m.wg.Bytes()) + "\npublic_key=" + hex.EncodeToString(peer[:]) +
		"\nendpoint=127.0.0.1:" + strconv.Itoa(int(to.port)) + "\nallowed_ip=" + to.addr.String() + "/128\npersistent_keepalive_interval=1\n"
	if err := m.dev.IpcSet(cfg); err != nil {
		m.t.Fatal(err)
	}
	if err := m.dev.Up(); err != nil {
		m.t.Fatal(err)
	}
}

func (m *poolMember) reaches(to *agent, port uint16) bool {
	ctx, cancel := context.WithTimeout(context.Background(), slow*2*time.Second)
	defer cancel()
	c, err := m.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to.addr, port))
	if err != nil {
		return false
	}
	defer c.Close()
	return echoes(c)
}

func (m *poolMember) serve(port uint16) {
	l, err := m.net.ListenTCPAddrPort(netip.AddrPortFrom(m.addr, port))
	if err != nil {
		m.t.Fatal(err)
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

func TestPoolMemberJoins(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	caps := must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area}, op.Cap{Action: op.ActPool, Area: area}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"), Caps: caps, NodeLimit: 6, DeviceLimit: 6,
		FactLimit: 30, Term: c.Time + 30*86400}
	c.Submit(0, c.Sign(&grant, true, &ad.key))

	ends := static{}
	srv, cold := newAgent(t, c, "srv", ends), newAgent(t, c, "cold", ends)
	srv.admit, cold.admit = true, true
	for _, a := range []*agent{srv, cold} {
		a.start()
		defer func() {
			if a.closer != nil {
				a.stop()
			}
		}()
		a.serve(22)
		a.serve(80)
	}
	ad.enroll(srv, "srv")
	ad.enroll(cold, "cold")
	pool := anchortest.Key(t, "ci")
	ad.send(op.KindPool, func(b *op.Body) {
		b.Pool = op.Pool{Key: anchortest.Pub(&pool), Tags: must(op.NewPaths(path("t1", "ci"))), Owner: path("t1"), MemberLimit: 2}
	}, &pool)
	ad.allow("ci", "srv", 22)

	m := newPoolMember(t, c, &pool, slow*25*time.Second)
	var ack []byte
	var cookie intro.MAC
	var nonce intro.Nonce
	within(t, slow*60*time.Second, "an ack from the linked node", func() bool { ack, cookie, nonce = m.introduce(srv); return ack != nil })
	np, _ := sig.ParsePublicKey(anchortest.Pub(&srv.node).Alg, anchortest.Pub(&srv.node).Bytes)
	if a, ok := intro.ParseAck(ack); !ok || !intro.VerifyAck(ack, []byte(anchortest.ChainID), &np) || a.NotAfter != m.d.NotAfter || a.Cookie != cookie || a.Nonce != nonce {
		t.Fatalf("ack %x", ack)
	}
	again, _, n2 := m.introduce(srv)
	if a, ok := intro.ParseAck(again); !ok || !intro.VerifyAck(again, []byte(anchortest.ChainID), &np) || a.Nonce != n2 || n2 == nonce {
		t.Fatal("a repeat got no ack for its nonce")
	}
	n, id := intro.Nonce{2}, m.d.Member.ID()
	if m.ask(netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), cold.port), intro.AppendHello(nil, &n, &id), intro.Cookie) != nil {
		t.Fatal("a node no pool is linked to answered a hello")
	}
	m.up(srv)
	m.serve(22)
	within(t, slow*20*time.Second, "the member's permitted flow", func() bool { return m.reaches(srv, 22) })
	if m.reaches(srv, 80) {
		t.Fatal("the member reached a port its pool is not allowed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), slow*2*time.Second)
	if c, err := srv.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(m.addr, 22)); err == nil {
		c.Close()
		cancel()
		t.Fatal("the node opened a flow to a member")
	}
	cancel()
	held, err := m.net.DialContextTCPAddrPort(context.Background(), netip.AddrPortFrom(srv.addr, 22))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	within(t, slow*40*time.Second, "removal at the delegation's end", func() bool { return broken(held) })
	t.Logf("member's flow broken %v after its NotAfter", time.Since(time.Unix(int64(m.d.NotAfter), 0)))
	if m.reaches(srv, 22) {
		t.Fatal("an expired member reached the node")
	}
}
