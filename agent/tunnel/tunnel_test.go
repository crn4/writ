package tunnel

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/state"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	tcp = 6
	udp = 17
)

type grant struct {
	src, dst state.FID
	proto    uint8
	port     uint16
}

type policy map[grant]bool

func (p policy) Permitted(src, dst state.FID, proto uint8, port uint16) bool {
	return p[grant{src, dst, proto, port}]
}

func (p policy) PermittedVia(state.FID, state.FID, *[16]byte, uint8, uint8, uint16) bool {
	return false
}

type ends map[[32]byte]netip.AddrPort

func (e ends) Endpoint(key *[32]byte) (string, bool) {
	a, ok := e[*key]
	return a.String(), ok
}

type open struct{}

func (open) Received([]byte) bool { return true }
func (open) Outbound([]byte) bool { return true }
func (open) Swap(*filter.View)    {}

func addr(n state.FID) [16]byte { return [16]byte{0xfd, 1, 2, 3, 4, 5, 15: byte(n)} }

func ip(n state.FID) netip.Addr { return netip.AddrFrom16(addr(n)) }

type node struct {
	id  state.FID
	pub [32]byte
	tun *Tunnel
	net *netstack.Net
}

func filterConfig() filter.Config {
	return filter.Config{Capacity: 1024, PerPeer: 64, IdleTCP: time.Minute, IdleTCPClosed: time.Minute, IdleUDP: time.Minute, IdleICMP: time.Minute, Fragments: 64, FragPeer: 8, FragIdle: time.Second}
}

func newNode(t *testing.T, id state.FID, flt Swapper, e ends, extra ...netip.Addr) *node {
	t.Helper()
	return newNodeWith(t, Config{}, id, flt, e, extra...)
}

func newNodeWith(t *testing.T, cfg Config, id state.FID, flt Swapper, e ends, extra ...netip.Addr) *node {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	td, tnet, err := netstack.CreateNetTUN(append([]netip.Addr{ip(id)}, extra...), nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	copy(cfg.PrivateKey[:], key.Bytes())
	tn, err := New(td, conn.NewStdNetBind(), cfg, flt, e, device.NewLogger(device.LogLevelSilent, ""))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tn.Close)
	n := &node{id: id, tun: tn, net: tnet}
	copy(n.pub[:], key.PublicKey().Bytes())
	get, err := tn.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(get) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "listen_port="); ok {
			port, err := strconv.Atoi(v)
			if err != nil {
				t.Fatal(err)
			}
			e[n.pub] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), uint16(port))
		}
	}
	return n
}

func newFilter(t *testing.T) *filter.Filter {
	start := time.Now()
	f, err := filter.New(filterConfig(), func() int64 { return int64(time.Since(start)) })
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func plan(self *node, peers ...*node) *dataplane.Config {
	c := &dataplane.Config{Self: self.id, IPv6: addr(self.id)}
	for _, p := range peers {
		c.Peers = append(c.Peers, dataplane.Peer{Node: p.id, WireGuard: p.pub, IPv6: addr(p.id)})
	}
	c.Index()
	return c
}

func serve(t *testing.T, n *node, port uint16) {
	t.Helper()
	l, err := n.net.ListenTCPAddrPort(netip.AddrPortFrom(ip(n.id), port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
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

func dial(from, to *node, port uint16, wait time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), slow*wait)
	defer cancel()
	return from.net.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(ip(to.id), port))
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

func reaches(t *testing.T, from, to *node, port uint16) bool {
	t.Helper()
	return connects(from, to, port, 5*time.Second)
}

func refused(t *testing.T, from, to *node, port uint16) bool {
	t.Helper()
	return !connects(from, to, port, time.Second)
}

func connects(from, to *node, port uint16, wait time.Duration) bool {
	c, err := dial(from, to, port, wait)
	if err != nil {
		return false
	}
	defer c.Close()
	return echoes(c)
}

func installed(t *testing.T, n *node, want ...*node) {
	t.Helper()
	get, err := n.tun.dev.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for line := range strings.Lines(get) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "public_key="); ok {
			keys = append(keys, v)
		}
	}
	if len(keys) != len(want) {
		t.Fatalf("node %d has %d peers, want %d", n.id, len(keys), len(want))
	}
	for _, w := range want {
		if !slices.Contains(keys, hex.EncodeToString(w.pub[:])) {
			t.Fatalf("node %d lacks peer %d", n.id, w.id)
		}
	}
}

func TestTunnel(t *testing.T) {
	e := ends{}
	me, n2, n3 := newNode(t, 1, newFilter(t), e), newNode(t, 2, newFilter(t), e), newNode(t, 3, newFilter(t), e)
	pol := policy{{2, 1, tcp, 22}: true, {1, 3, tcp, 443}: true}
	apply := func(n *node, p policy, peers ...*node) {
		t.Helper()
		if err := n.tun.Apply(plan(n, peers...), p); err != nil {
			t.Fatal(err)
		}
	}
	apply(me, pol, n2, n3)
	apply(n2, pol, me)
	apply(n3, pol, me)
	installed(t, me, n2, n3)
	serve(t, me, 22)
	serve(t, me, 23)
	serve(t, n2, 22)
	serve(t, n3, 443)
	held, err := dial(n2, me, 22, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	for _, c := range []struct {
		name     string
		from, to *node
		port     uint16
		ok       bool
	}{
		{"permitted inbound", n2, me, 22, true},
		{"other port", n2, me, 23, false},
		{"not permitted the other way", me, n2, 22, false},
		{"permitted outbound", me, n3, 443, true},
		{"another source", n3, me, 22, false},
	} {
		if got := c.ok && reaches(t, c.from, c.to, c.port) || !c.ok && !refused(t, c.from, c.to, c.port); got != c.ok {
			t.Fatalf("%s: got %v, want %v", c.name, got, c.ok)
		}
	}
	if !echoes(held) {
		t.Fatal("open flow broken")
	}
	revoked := policy{{1, 3, tcp, 443}: true}
	apply(me, revoked, n3)
	apply(n2, revoked)
	installed(t, me, n3)
	if echoes(held) {
		t.Fatal("flow survived the revocation")
	}
	if !reaches(t, me, n3, 443) {
		t.Fatal("unrelated flow broken")
	}
	me.tun.Stale()
	installed(t, me)
	if !refused(t, me, n3, 443) {
		t.Fatal("stale node reached a peer")
	}
}

func TestDishonestPeer(t *testing.T) {
	e := ends{}
	me := newNode(t, 1, newFilter(t), e)
	n2 := newNode(t, 2, newFilter(t), e)
	liar := newNode(t, 3, open{}, e, ip(2))
	pol := policy{{2, 1, udp, 53}: true, {3, 1, udp, 53}: true}
	if err := me.tun.Apply(plan(me, n2, liar), pol); err != nil {
		t.Fatal(err)
	}
	if err := liar.tun.Apply(plan(liar, me), pol); err != nil {
		t.Fatal(err)
	}
	l, err := me.net.ListenUDPAddrPort(netip.AddrPortFrom(ip(1), 53))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	send := func(from netip.Addr) bool {
		c, err := liar.net.DialUDPAddrPort(netip.AddrPortFrom(from, 4000), netip.AddrPortFrom(ip(1), 53))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		buf := make([]byte, 64)
		for range 3 {
			if _, err := c.Write([]byte(from.String())); err != nil {
				t.Fatal(err)
			}
			l.SetReadDeadline(time.Now().Add(time.Second))
			n, err := l.Read(buf)
			if err == nil {
				return string(buf[:n]) == from.String()
			}
		}
		return false
	}
	if !send(ip(3)) {
		t.Fatal("own address refused")
	}
	if send(ip(2)) {
		t.Fatal("a peer's packet with another peer's source address delivered")
	}
	serve(t, me, 22)
	serve(t, liar, 80)
	if !refused(t, liar, me, 22) {
		t.Fatal("a peer opened a flow it has no right to")
	}
	if !refused(t, me, liar, 80) {
		t.Fatal("the node opened a flow it has no right to")
	}
}

type forged struct{ ends }

func (forged) Endpoint(*[32]byte) (string, bool) { return "203.0.113.1:1\nreplace_peers=true", true }

func TestForgedEndpointDeniesOnlyThatPeer(t *testing.T) {
	e := ends{}
	me, n3 := newNode(t, 1, newFilter(t), e), newNode(t, 3, newFilter(t), e)
	pol := policy{{1, 3, tcp, 443}: true, {1, 4, tcp, 443}: true}
	if err := n3.tun.Apply(plan(n3, me), pol); err != nil {
		t.Fatal(err)
	}
	if err := me.tun.Apply(plan(me, n3), pol); err != nil {
		t.Fatal(err)
	}
	serve(t, n3, 443)
	if !reaches(t, me, n3, 443) {
		t.Fatal("permitted flow refused")
	}
	n4 := newNode(t, 4, newFilter(t), e)
	me.tun.ends = forged{e}
	if err := me.tun.Apply(plan(me, n3, n4), pol); err != nil {
		t.Fatal(err)
	}
	installed(t, me, n3, n4)
	if !reaches(t, me, n3, 443) {
		t.Fatal("a forged endpoint of one peer cut another")
	}
}

func TestUnsortedPlanFailsClosed(t *testing.T) {
	e := ends{}
	me, n2, n3 := newNode(t, 1, newFilter(t), e), newNode(t, 2, newFilter(t), e), newNode(t, 3, newFilter(t), e)
	pol := policy{{1, 3, tcp, 443}: true, {1, 2, tcp, 443}: true}
	if err := n3.tun.Apply(plan(n3, me), pol); err != nil {
		t.Fatal(err)
	}
	if err := me.tun.Apply(plan(me, n2, n3), pol); err != nil {
		t.Fatal(err)
	}
	serve(t, n3, 443)
	if !reaches(t, me, n3, 443) {
		t.Fatal("permitted flow refused")
	}
	c := plan(me, n2, n3)
	c.Peers[0], c.Peers[1] = c.Peers[1], c.Peers[0]
	if err := me.tun.Apply(c, pol); !errors.Is(err, ErrUnsorted) {
		t.Fatalf("got %v, want ErrUnsorted", err)
	}
	installed(t, me)
	if !refused(t, me, n3, 443) {
		t.Fatal("tunnel not stale after a failed Apply")
	}
}

func v4(n state.FID) [4]byte { return [4]byte{100, 64, 0, byte(n)} }

func plan4(self *node, peers ...*node) *dataplane.Config {
	c := &dataplane.Config{Self: self.id, IPv6: addr(self.id), HasIPv4: true, IPv4: v4(self.id)}
	for _, p := range peers {
		c.Peers = append(c.Peers, dataplane.Peer{Node: p.id, WireGuard: p.pub, IPv6: addr(p.id), HasIPv4: true, IPv4: v4(p.id)})
	}
	c.Index()
	return c
}

func TestIPv4(t *testing.T) {
	e := ends{}
	ip4 := func(n state.FID) netip.Addr { return netip.AddrFrom4(v4(n)) }
	me := newNode(t, 1, newFilter(t), e, ip4(1))
	n2 := newNode(t, 2, newFilter(t), e, ip4(2))
	liar := newNode(t, 3, open{}, e, ip4(3), ip4(2))
	pol := policy{{2, 1, udp, 53}: true, {3, 1, udp, 54}: true}
	for _, a := range []struct {
		n     *node
		peers []*node
	}{{me, []*node{n2, liar}}, {n2, []*node{me}}, {liar, []*node{me}}} {
		if err := a.n.tun.Apply(plan4(a.n, a.peers...), pol); err != nil {
			t.Fatal(err)
		}
	}
	sent := 0
	listen := func(port uint16) func(from *node, src netip.Addr) bool {
		l, err := me.net.ListenUDPAddrPort(netip.AddrPortFrom(ip4(1), port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return func(from *node, src netip.Addr) bool {
			c, err := from.net.DialUDPAddrPort(netip.AddrPortFrom(src, 4000), netip.AddrPortFrom(ip4(1), port))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			sent++
			payload := src.String() + "#" + strconv.Itoa(sent)
			buf := make([]byte, 64)
			for range 3 {
				if _, err := c.Write([]byte(payload)); err != nil {
					t.Fatal(err)
				}
				l.SetReadDeadline(time.Now().Add(time.Second))
				for {
					n, err := l.Read(buf)
					if err != nil {
						break
					}
					if string(buf[:n]) == payload {
						return true
					}
				}
			}
			return false
		}
	}
	s53, s54 := listen(53), listen(54)
	for _, c := range []struct {
		name string
		got  bool
		want bool
	}{
		{"permitted", s53(n2, ip4(2)), true},
		{"other port", s54(n2, ip4(2)), false},
		{"dishonest peer's own permitted flow", s54(liar, ip4(3)), true},
		{"another peer's source", s53(liar, ip4(2)), false},
		{"flow without a right", s53(liar, ip4(3)), false},
	} {
		if c.got != c.want {
			t.Fatalf("%s: got %v, want %v", c.name, c.got, c.want)
		}
	}
}

func TestSetEndpoint(t *testing.T) {
	e1, e2 := ends{}, ends{}
	me, n2 := newNode(t, 1, newFilter(t), e1), newNode(t, 2, newFilter(t), e2)
	pol := policy{{1, 2, tcp, 22}: true}
	if err := me.tun.Apply(plan(me, n2), pol); err != nil {
		t.Fatal(err)
	}
	if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
		t.Fatal(err)
	}
	serve(t, n2, 22)
	if connects(me, n2, 22, 2*time.Second) {
		t.Fatal("reached a peer without an endpoint")
	}
	if err := me.tun.SetEndpoint(&[32]byte{9}, e2[n2.pub].String()); err != nil {
		t.Fatal(err)
	}
	installed(t, me, n2)
	if err := me.tun.SetEndpoint(&n2.pub, e2[n2.pub].String()); err != nil {
		t.Fatal(err)
	}
	if !reaches(t, me, n2, 22) {
		t.Fatal("the endpoint set on an installed peer is not used")
	}
	if p, err := me.tun.Port(); err != nil || p != e1[me.pub].Port() {
		t.Fatalf("port %d %v, want %d", p, err, e1[me.pub].Port())
	}
	me.tun.Stale()
	if err := me.tun.SetEndpoint(&n2.pub, e2[n2.pub].String()); err != nil {
		t.Fatal(err)
	}
	installed(t, me)
}

func handshake(t *testing.T, n *node, peer [32]byte) Stat {
	t.Helper()
	hs, err := n.tun.Stats(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hs {
		if h.WireGuard == peer {
			return h
		}
	}
	return Stat{}
}

func TestSetEndpointHandshakesAtOnce(t *testing.T) {
	for _, keepalive := range []uint16{0, 7} {
		t.Run(strconv.Itoa(int(keepalive)), func(t *testing.T) { handshakesAtOnce(t, keepalive) })
	}
}

func handshakesAtOnce(t *testing.T, keepalive uint16) {
	e1, e2 := ends{}, ends{}
	cfg := Config{Keepalive: keepalive}
	me, n2 := newNodeWith(t, cfg, 1, newFilter(t), e1), newNodeWith(t, cfg, 2, newFilter(t), e2)
	pol := policy{{1, 2, tcp, 22}: true}
	if err := me.tun.Apply(plan(me, n2), pol); err != nil {
		t.Fatal(err)
	}
	if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
		t.Fatal(err)
	}
	if h := handshake(t, me, n2.pub); h.WireGuard != n2.pub || !h.Last.IsZero() || h.Endpoint != "" {
		t.Fatalf("before an endpoint %+v", h)
	}
	if get, err := me.tun.dev.IpcGet(); err != nil || !strings.Contains(get, "persistent_keepalive_interval=0\n") {
		t.Fatalf("keepalive without an endpoint: %v\n%s", err, get)
	}
	if err := me.tun.SetEndpoint(&n2.pub, e2[n2.pub].String()); err != nil {
		t.Fatal(err)
	}
	if get, err := me.tun.dev.IpcGet(); err != nil || !strings.Contains(get, "persistent_keepalive_interval="+strconv.Itoa(int(keepalive))+"\n") {
		t.Fatalf("keepalive not set with the endpoint: %v\n%s", err, get)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		a, b := handshake(t, me, n2.pub), handshake(t, n2, me.pub)
		if !a.Last.IsZero() && a.Endpoint == e2[n2.pub].String() && !b.Last.IsZero() && strings.HasSuffix(b.Endpoint, ":"+strconv.Itoa(int(e1[me.pub].Port()))) {
			if a.Tx == 0 || b.Tx == 0 {
				t.Fatalf("no byte counters: %+v %+v", a, b)
			}
			if err := me.tun.SetEndpoint(&n2.pub, e2[n2.pub].String()); err != nil {
				t.Fatal(err)
			}
			for until := time.Now().Add(8 * time.Second); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
				if handshake(t, me, n2.pub).Last.After(a.Last) {
					return
				}
			}
			t.Fatal("setting an endpoint on a live session did not start a handshake")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no handshake without traffic: %+v %+v", handshake(t, me, n2.pub), handshake(t, n2, me.pub))
}

func TestFirstEndpointSendsStagedPackets(t *testing.T) {
	e1, e2 := ends{}, ends{}
	me, n2 := newNode(t, 1, newFilter(t), e1), newNode(t, 2, newFilter(t), e2)
	pol := policy{{1, 2, tcp, 22}: true}
	if err := me.tun.Apply(plan(me, n2), pol); err != nil {
		t.Fatal(err)
	}
	if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
		t.Fatal(err)
	}
	serve(t, n2, 22)
	got := make(chan bool, 1)
	go func() { got <- connects(me, n2, 22, 4*time.Second) }()
	time.Sleep(300 * time.Millisecond)
	if h := handshake(t, me, n2.pub); h.Endpoint != "" || h.Tx != 0 {
		t.Fatalf("sent before an endpoint: %+v", h)
	}
	set := time.Now()
	if err := me.tun.SetEndpoint(&n2.pub, e2[n2.pub].String()); err != nil {
		t.Fatal(err)
	}
	if !<-got {
		t.Fatal("the staged connection never went through")
	}
	if d := time.Since(set); d > 700*time.Millisecond && !race {
		t.Fatalf("the staged packet left %v after the endpoint, not at once", d)
	}
}

func TestFirstEndpointOnARoamedSession(t *testing.T) {
	e1, e2 := ends{}, ends{}
	me, n2 := newNode(t, 1, newFilter(t), e1), newNode(t, 2, newFilter(t), e2)
	pol := policy{{2, 1, tcp, 22}: true}
	if err := me.tun.Apply(plan(me, n2), pol); err != nil {
		t.Fatal(err)
	}
	if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
		t.Fatal(err)
	}
	if err := n2.tun.SetEndpoint(&me.pub, e1[me.pub].String()); err != nil {
		t.Fatal(err)
	}
	serve(t, me, 22)
	if !reaches(t, n2, me, 22) {
		t.Fatal("no session from the peer")
	}
	h := handshake(t, me, n2.pub)
	if h.Endpoint == "" || h.Last.IsZero() {
		t.Fatalf("the peer's endpoint was not learned from its packets: %+v", h)
	}
	if err := me.tun.SetEndpoint(&n2.pub, h.Endpoint); err != nil {
		t.Fatal(err)
	}
	if !connects(n2, me, 22, 700*time.Millisecond) {
		t.Fatal("the session stalled after the first endpoint")
	}
	for until := time.Now().Add(time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
		if now := handshake(t, me, n2.pub); !now.Last.Equal(h.Last) {
			t.Fatalf("the first endpoint started a new handshake: %v, then %v", h.Last, now.Last)
		}
	}
}

func TestEndpointOnALiveSessionKeepsIt(t *testing.T) {
	for _, c := range []struct {
		name   string
		shared bool
	}{{"an endpoint set on the device", false}, {"an endpoint from the book at install", true}} {
		t.Run(c.name, func(t *testing.T) {
			e1, e2 := ends{}, ends{}
			if c.shared {
				e2 = e1
			}
			cfg := Config{Retry: 100 * time.Millisecond}
			me, n2 := newNodeWith(t, cfg, 1, newFilter(t), e1), newNodeWith(t, cfg, 2, newFilter(t), e2)
			pol := policy{{1, 2, tcp, 22}: true}
			if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
				t.Fatal(err)
			}
			if err := me.tun.Apply(plan(me, n2), pol); err != nil {
				t.Fatal(err)
			}
			serve(t, n2, 22)
			if !c.shared {
				if err := me.tun.SetEndpoint(&n2.pub, e2[n2.pub].String()); err != nil {
					t.Fatal(err)
				}
			}
			if !reaches(t, me, n2, 22) {
				t.Fatal("no session")
			}
			h := handshake(t, me, n2.pub)
			if err := me.tun.Apply(plan(me, n2), pol); err != nil {
				t.Fatal(err)
			}
			if err := me.tun.SetEndpoint(&n2.pub, e2[n2.pub].String()); err != nil {
				t.Fatal(err)
			}
			if !connects(me, n2, 22, 700*time.Millisecond) {
				t.Fatal("a live session stalled after its endpoint was set again")
			}
			for until := time.Now().Add(time.Second); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
				if now := handshake(t, me, n2.pub); !now.Last.Equal(h.Last) {
					t.Fatalf("an answered peer got a new handshake: %v, then %v", h.Last, now.Last)
				}
			}
		})
	}
}

func TestHandshakeRetriedForAPeerThatLearnsLate(t *testing.T) {
	e1, e2 := ends{}, ends{}
	cfg := Config{Retry: 150 * time.Millisecond}
	me, n2 := newNodeWith(t, cfg, 1, newFilter(t), e1), newNodeWith(t, cfg, 2, newFilter(t), e2)
	pol := policy{{1, 2, tcp, 22}: true}
	if err := me.tun.Apply(plan(me, n2), pol); err != nil {
		t.Fatal(err)
	}
	if err := n2.tun.Apply(plan(n2), pol); err != nil {
		t.Fatal(err)
	}
	serve(t, n2, 22)
	if err := me.tun.SetEndpoint(&n2.pub, e2[n2.pub].String()); err != nil {
		t.Fatal(err)
	}
	got := make(chan bool, 1)
	go func() { got <- connects(me, n2, 22, 4*time.Second) }()
	time.Sleep(300 * time.Millisecond)
	if err := n2.tun.Apply(plan(n2, me), pol); err != nil {
		t.Fatal(err)
	}
	learned := time.Now()
	if !<-got {
		t.Fatal("never connected")
	}
	if d := time.Since(learned); d > 1500*time.Millisecond && !race {
		t.Fatalf("connected %v after the peer learned of this node, not within 1.5s", d)
	}
}

type viewRecorder struct {
	*filter.Filter
	views []*filter.View
}

func (r *viewRecorder) Swap(v *filter.View) {
	r.views = append(r.views, v)
	r.Filter.Swap(v)
}

func TestSetForward(t *testing.T) {
	rec := &viewRecorder{Filter: newFilter(t)}
	me := newNode(t, 1, rec, ends{})
	fw := &filter.Forward{}
	me.tun.SetForward(fw)
	for _, v := range rec.views {
		if v != nil {
			t.Fatal("a view installed before any plan")
		}
	}
	if err := me.tun.Apply(plan(me), policy{}); err != nil {
		t.Fatal(err)
	}
	if v := rec.views[len(rec.views)-1]; v == nil || v.Forward != fw {
		t.Fatal("the plan's view lacks the forwarding set")
	}
	n0 := len(rec.views)
	prepared := &filter.Forward{}
	me.tun.PrepareForward(prepared)
	if len(rec.views) != n0 {
		t.Fatal("preparing a forwarding set swapped the view")
	}
	if err := me.tun.Apply(plan(me), policy{}); err != nil || rec.views[len(rec.views)-1].Forward != prepared {
		t.Fatal("the next plan did not take the prepared forwarding set")
	}
	other := &filter.Forward{}
	me.tun.SetForward(other)
	if v := rec.views[len(rec.views)-1]; v == nil || v.Forward != other || v.Self != 1 {
		t.Fatal("a new forwarding set did not replace the view's")
	}
	me.tun.Stale()
	n := len(rec.views)
	me.tun.SetForward(fw)
	if len(rec.views) != n || rec.views[n-1] != nil {
		t.Fatal("a forwarding set brought back the view of a stale tunnel")
	}
}
