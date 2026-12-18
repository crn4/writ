package tunnel

import (
	"crypto/ecdh"
	"crypto/rand"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func exitRoutes() []op.Prefix {
	return slices.Concat(dataplane.Routable(network, pfx("0.0.0.0/0")), dataplane.Routable(network, pfx("::/0")))
}

func exitPlan(self *node, peers []*node, exit *node) *dataplane.Config {
	c := plan(self, peers...)
	for i := range c.Peers {
		if c.Peers[i].Node == exit.id {
			c.Peers[i].Routes = exitRoutes()
		}
	}
	c.Network = network
	c.Index()
	return c
}

type held struct {
	*filter.Filter
	after  bool
	armed  atomic.Bool
	at     chan struct{}
	resume chan struct{}
}

func (h *held) Swap(v *filter.View) {
	if h.after {
		h.Filter.Swap(v)
	}
	if h.armed.Load() {
		h.at <- struct{}{}
		<-h.resume
	}
	if !h.after {
		h.Filter.Swap(v)
	}
}

func received(l net.PacketConn, payload string) bool {
	buf := make([]byte, 64)
	l.SetReadDeadline(time.Now().Add(slow * 300 * time.Millisecond))
	for {
		n, _, err := l.ReadFrom(buf)
		if err != nil {
			return false
		}
		if string(buf[:n]) == payload {
			return true
		}
	}
}

func exitWindow(t *testing.T, added bool) {
	e := ends{}
	h := &held{Filter: newFilter(t), after: added, at: make(chan struct{}), resume: make(chan struct{})}
	me := newNode(t, 1, h, e, netip.AddrFrom4(v4(1)))
	p := newNode(t, 2, open{}, e)
	exit := newNode(t, 5, open{}, e, ip(2), netip.AddrFrom4(v4(2)), netip.AddrFrom4(v4(5)))
	pol := policy{{2, 1, udp, 53}: true, {1, 2, udp, 54}: true, {5, 1, udp, 53}: true, {1, 5, udp, 54}: true}
	if err := exit.tun.Apply(plan4(exit, me), policy{}); err != nil {
		t.Fatal(err)
	}
	if err := p.tun.Apply(plan(p, me), policy{}); err != nil {
		t.Fatal(err)
	}
	before, during := []*node{exit}, []*node{p, exit}
	if !added {
		before, during = during, before
	}
	dual := func(peers []*node) *dataplane.Config {
		c := exitPlan(me, peers, exit)
		c.HasIPv4, c.IPv4 = true, v4(1)
		for i := range c.Peers {
			c.Peers[i].HasIPv4, c.Peers[i].IPv4 = true, v4(c.Peers[i].Node)
		}
		c.Index()
		return c
	}
	if err := me.tun.Apply(dual(before), pol); err != nil {
		t.Fatal(err)
	}
	listen := func(n *node, a netip.Addr, port uint16) func(string) bool {
		l, err := n.net.ListenUDPAddrPort(netip.AddrPortFrom(a, port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		return func(s string) bool { return received(l, s) }
	}
	dial := func(n *node, from netip.Addr, fport uint16, to netip.Addr, tport uint16) func(string) {
		c, err := n.net.DialUDPAddrPort(netip.AddrPortFrom(from, fport), netip.AddrPortFrom(to, tport))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return func(s string) { c.Write([]byte(s)) }
	}
	mine4, peer4, exit4 := netip.AddrFrom4(v4(1)), netip.AddrFrom4(v4(2)), netip.AddrFrom4(v4(5))
	mine6, mineV4 := listen(me, ip(1), 53), listen(me, mine4, 53)
	theirs6, theirs4 := listen(exit, ip(2), 54), listen(exit, peer4, 54)
	own6, own4 := listen(exit, ip(5), 54), listen(exit, exit4, 54)
	cases := []struct {
		name string
		send func(string)
		got  func(string) bool
		want bool
	}{
		{"the exit's own IPv6 source", dial(exit, ip(5), 4002, ip(1), 53), mine6, true},
		{"the exit's own IPv4 source", dial(exit, exit4, 4002, mine4, 53), mineV4, true},
		{"to the exit's own IPv6 address", dial(me, ip(1), 4003, ip(5), 54), own6, true},
		{"to the exit's own IPv4 address", dial(me, mine4, 4003, exit4, 54), own4, true},
		{"the peer's IPv6 source from the exit", dial(exit, ip(2), 4000, ip(1), 53), mine6, false},
		{"the peer's IPv4 source from the exit", dial(exit, peer4, 4000, mine4, 53), mineV4, false},
		{"to the peer's IPv6 address, reaching the exit", dial(me, ip(1), 4001, ip(2), 54), theirs6, false},
		{"to the peer's IPv4 address, reaching the exit", dial(me, mine4, 4001, peer4, 54), theirs4, false},
	}
	check := func(stage string) {
		for _, c := range cases {
			payload := stage + " " + c.name
			got := false
			for range 3 {
				c.send(payload)
				if got = c.got(payload); got {
					break
				}
			}
			if got != c.want {
				t.Errorf("%s, %s: %v, want %v", stage, c.name, got, c.want)
			}
		}
	}
	check("steady")
	h.armed.Store(true)
	done := make(chan error, 1)
	go func() { done <- me.tun.Apply(dual(during), pol) }()
	<-h.at
	h.armed.Store(false)
	check("during Apply")
	close(h.resume)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	check("after Apply")
}

func TestExitCannotActAsANewPeerDuringApply(t *testing.T)     { exitWindow(t, true) }
func TestExitCannotActAsARemovedPeerDuringApply(t *testing.T) { exitWindow(t, false) }

func BenchmarkAllowedIPsUnderExit(b *testing.B) {
	td, _, err := netstack.CreateNetTUN([]netip.Addr{ip(1)}, nil, 1280)
	if err != nil {
		b.Fatal(err)
	}
	dev := device.NewDevice(td, conn.NewStdNetBind(), device.NewLogger(device.LogLevelSilent, ""))
	b.Cleanup(dev.Close)
	const peers = 64
	c := &dataplane.Config{Self: 1, IPv6: addr(1), Network: network}
	for n := range state.FID(peers) {
		key, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		c.Peers = append(c.Peers, dataplane.Peer{Node: n + 2, WireGuard: [32]byte(key.PublicKey().Bytes()), IPv6: addr(n + 2), HasIPv4: true, IPv4: v4(n + 2)})
	}
	for _, x := range []struct {
		name   string
		routes []op.Prefix
	}{
		{"exit", exitRoutes()},
		{"none", nil},
	} {
		var table device.AllowedIPs
		for i := range c.Peers {
			p := &c.Peers[i]
			wp := dev.LookupPeer(device.NoisePublicKey(p.WireGuard))
			if wp == nil {
				if wp, err = dev.NewPeer(device.NoisePublicKey(p.WireGuard)); err != nil {
					b.Fatal(err)
				}
			}
			table.Insert(netip.PrefixFrom(netip.AddrFrom16(p.IPv6), 128), wp)
			table.Insert(netip.PrefixFrom(netip.AddrFrom4(p.IPv4), 32), wp)
			if i == 0 {
				for _, r := range x.routes {
					table.Insert(dataplane.NetPrefix(r), wp)
				}
			}
		}
		for _, d := range []struct {
			name string
			addr []byte
		}{
			{"peer IPv6", ip(peers).AsSlice()},
			{"peer IPv4", netip.AddrFrom4(v4(peers)).AsSlice()},
			{"internet IPv4", netip.MustParseAddr("198.51.100.7").AsSlice()},
		} {
			want := table.Lookup(d.addr) != nil
			if want != (x.routes != nil || d.name != "internet IPv4") {
				b.Fatalf("%s, %s: routed %v", x.name, d.name, want)
			}
			b.Run(x.name+"/"+d.name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if (table.Lookup(d.addr) != nil) != want {
						b.Fatal("lookup changed")
					}
				}
			})
		}
	}
}
