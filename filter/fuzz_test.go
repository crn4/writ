package filter

import (
	"encoding/binary"
	"slices"
	"testing"

	"github.com/crn4/writ/state"
)

var universe = []grant{
	{1, me, protoTCP, 22}, {2, me, protoTCP, 22}, {me, 2, protoTCP, 443}, {me, 3, protoUDP, 53},
	{3, me, protoICMPv6, 0}, {me, 1, protoICMPv6, 0}, {2, me, protoUDP, 53}, {me, 1, protoTCP, 22},
}

var fuzzPorts = []uint16{22, 443, 53, 5000, 7}

type refKey struct {
	v6     bool
	node   state.FID
	proto  uint8
	local  uint16
	remote uint16
}

type refFlow struct {
	out bool
}

type reference struct {
	grants  map[grant]bool
	live    bool
	flows   map[refKey]refFlow
	gateway bool
	via     []viaGrant
	fwd     map[refFwd]bool
	routes  []routeTo
	cvia    []clientGrant
	routed  map[refRouted]state.FID
	members []state.FID
}

var poolUniverse = []grant{{pool, me, protoTCP, 22}, {pool, me, protoICMPv6, 0}}

func fid(n state.FID) state.FID {
	if n == memberA || n == memberB {
		return pool
	}
	return n
}

func (r *reference) known(n state.FID) bool {
	return n >= 1 && n <= 3 || slices.Contains(r.members, n)
}

type refRouted struct {
	target int
	proto  uint8
	lport  uint16
	tport  uint16
}

type refFwd struct {
	node   state.FID
	target int
	proto  uint8
	cport  uint16
	tport  uint16
}

var (
	lanTargets  = []string{"10.1.1.1", "192.168.1.5", "192.168.1.200", "127.0.0.2", "8.8.8.8"}
	lanOpen     = []bool{true, false, true, false, true}
	viaUniverse = []viaGrant{
		{1, opPrefix("0.0.0.0/0"), protoTCP, 443}, {2, opPrefix("0.0.0.0/0"), protoUDP, 53},
		{3, opPrefix("0.0.0.0/0"), protoICMP, 0}, {1, opPrefix("10.0.0.0/8"), protoTCP, 22},
	}
)

func (r *reference) permittedVia(node state.FID, target int, proto uint8, port uint16) bool {
	if proto != protoTCP && proto != protoUDP {
		port = 0
	}
	a, _ := family(ptr(ip(lanTargets[target])))
	for _, v := range r.via {
		if v.src == node && v.proto == proto && (v.port == 0 || v.port == port) && within(&v.prefix, &a) {
			return true
		}
	}
	return false
}

var (
	routeUniverse = []routeTo{
		{opPrefix("10.1.0.0/16"), 1}, {opPrefix("192.168.0.0/16"), 2}, {opPrefix("8.8.8.0/24"), 3}, {opPrefix("127.0.0.0/8"), 1},
	}
	clientUniverse = []clientGrant{
		{1, opPrefix("10.1.0.0/16"), protoTCP, 443}, {2, opPrefix("192.168.0.0/16"), protoUDP, 53}, {3, opPrefix("8.8.8.0/24"), protoICMP, 0},
		{1, opPrefix("10.0.0.0/8"), protoTCP, 22}, {2, opPrefix("10.1.0.0/16"), protoTCP, 443}, {1, opPrefix("127.0.0.0/8"), protoTCP, 443},
	}
)

func (r *reference) viaOf(target int) (state.FID, bool) {
	a, size := family(ptr(ip(lanTargets[target])))
	for _, rt := range r.routes {
		if rt.prefix.Size == size && within(&rt.prefix, &a) {
			return rt.node, true
		}
	}
	return 0, false
}

func (r *reference) clientPermitted(gw state.FID, target int, proto uint8, port uint16) bool {
	if proto != protoTCP && proto != protoUDP {
		port = 0
	}
	a, _ := family(ptr(ip(lanTargets[target])))
	for _, g := range r.cvia {
		if g.gw == gw && g.proto == proto && (g.port == 0 || g.port == port) && within(&g.prefix, &a) {
			return true
		}
	}
	return false
}

func (r *reference) routedOut(target int, proto uint8, lport, tport uint16, reply bool) bool {
	gw, ok := r.viaOf(target)
	if !r.live || !ok {
		return false
	}
	k := refRouted{target, proto, lport, tport}
	if node, open := r.routed[k]; open {
		return node == gw && (proto != protoICMP || !reply)
	}
	if reply || !r.clientPermitted(gw, target, proto, tport) {
		return false
	}
	r.routed[k] = gw
	return true
}

func (r *reference) routedIn(peer state.FID, check bool, target int, proto uint8, lport, tport uint16, reply bool) bool {
	gw, ok := r.viaOf(target)
	if !r.live || !ok || check && peer != gw {
		return false
	}
	node, open := r.routed[refRouted{target, proto, lport, tport}]
	return open && node == gw && (proto != protoICMP || reply)
}

func ptr(a [16]byte) *[16]byte { return &a }

func (r *reference) forwardIn(node state.FID, target int, proto uint8, cport, tport uint16, reply bool) bool {
	if !r.live || !r.gateway || node < 1 || node > 3 {
		return false
	}
	k := refFwd{node, target, proto, cport, tport}
	if r.fwd[k] {
		return proto != protoICMP || !reply
	}
	if reply || !lanOpen[target] || !r.permittedVia(node, target, proto, tport) {
		return false
	}
	r.fwd[k] = true
	return true
}

func (r *reference) forwardOut(node state.FID, target int, proto uint8, cport, tport uint16, reply bool) bool {
	if !r.live || !r.gateway || node < 1 || node > 3 {
		return false
	}
	return r.fwd[refFwd{node, target, proto, cport, tport}] && (proto != protoICMP || reply)
}

func (r *reference) permitted(src, dst state.FID, proto uint8, port uint16) bool {
	if proto != protoTCP && proto != protoUDP {
		port = 0
	}
	return r.grants[grant{fid(src), fid(dst), proto, port}]
}

func (r *reference) swap(live bool, grants map[grant]bool, members []state.FID) {
	r.live, r.grants, r.members = live, grants, members
	for k := range r.fwd {
		if !live || !r.gateway || !lanOpen[k.target] || !r.permittedVia(k.node, k.target, k.proto, k.tport) {
			delete(r.fwd, k)
		}
	}
	for k, gw := range r.routed {
		if node, ok := r.viaOf(k.target); !live || !ok || node != gw || !r.clientPermitted(gw, k.target, k.proto, k.tport) {
			delete(r.routed, k)
		}
	}
	for k, fl := range r.flows {
		ok := live && r.known(k.node)
		if ok && fl.out {
			ok = r.permitted(me, k.node, k.proto, k.remote)
		} else if ok {
			ok = r.permitted(k.node, me, k.proto, k.local)
		}
		if !ok {
			delete(r.flows, k)
		}
	}
}

func (r *reference) inbound(v6 bool, peer, src state.FID, proto uint8, sport, dport uint16, reply bool) bool {
	if !r.live || src != peer || !r.known(src) {
		return false
	}
	k := refKey{v6, src, proto, dport, sport}
	if fl, ok := r.flows[k]; ok {
		return proto != protoICMPv6 || reply == fl.out
	}
	if reply || !r.permitted(src, me, proto, dport) {
		return false
	}
	r.flows[k] = refFlow{}
	return true
}

func (r *reference) outbound(v6 bool, dst state.FID, proto uint8, sport, dport uint16, reply bool) bool {
	if !r.live || !r.known(dst) {
		return false
	}
	k := refKey{v6, dst, proto, sport, dport}
	if fl, ok := r.flows[k]; ok {
		return proto != protoICMPv6 || reply != fl.out
	}
	if reply || !r.permitted(me, dst, proto, dport) {
		return false
	}
	r.flows[k] = refFlow{out: true}
	return true
}

func build(proto uint8, src, dst [16]byte, sport, dport uint16, reply bool, v6 bool) []byte {
	var l4 []byte
	switch proto {
	case protoICMPv6:
		typ := uint8(128)
		if reply {
			typ = 129
		}
		l4 = echo(typ, sport)
	case protoICMP:
		typ := uint8(8)
		if reply {
			typ = 0
		}
		l4 = echo(typ, sport)
	default:
		l4 = ports(sport, dport)
	}
	if v6 {
		return ip6(src, dst, proto, l4)
	}
	return ip4(src, dst, proto, l4)
}

func slotOf(f *Filter, n state.FID) int {
	if n != memberA && n != memberB {
		return int(n) - 1
	}
	if v := f.view.Load(); v != nil {
		return v.Peers.(memberPeers).slot(n)
	}
	return -1
}

func FuzzFilter(f *testing.F) {
	f.Add([]byte{0, 0xff, 0xf1, 1, 1, 0, 1, 4, 1, 22, 22, 0, 1, 5, 1, 22, 22, 0, 2, 4, 1, 22, 22, 0, 0, 0xff, 0xa1, 1, 1, 0, 1, 4, 1, 22, 22, 4})
	f.Add([]byte{0, 0xff, 1, 1, 1, 0, 0, 0, 1, 2, 0, 1, 1, 2, 2, 1, 1, 0})
	f.Add([]byte{0, 0x3f, 2, 1, 1, 2, 2, 1, 1, 1, 0, 0, 0, 0x01, 1, 1, 0, 3, 3, 2, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		flt, _ := newFilter(t, 4096)
		r := &reference{flows: map[refKey]refFlow{}, fwd: map[refFwd]bool{}, routed: map[refRouted]state.FID{}}
		for len(data) >= 6 && len(r.flows)+len(r.fwd)+len(r.routed) < 1000 {
			op, a, b, c, d, e := data[0]%7, data[1], data[2], data[3], data[4], data[5]
			data = data[6:]
			switch op {
			case 0:
				grants := map[grant]bool{}
				pol := policy{}
				for i, g := range universe {
					if a&(1<<i) != 0 {
						grants[g], pol[g] = true, true
					}
				}
				for i, g := range poolUniverse {
					if b&(0x40<<i) != 0 {
						grants[g], pol[g] = true, true
					}
				}
				var members []state.FID
				for i, m := range []state.FID{memberA, memberB} {
					if b&(0x10<<i) != 0 {
						members = append(members, m)
					}
				}
				live := b%8 != 0
				r.gateway, r.via = b&8 != 0, nil
				for i, g := range viaUniverse {
					if c&(1<<i) != 0 {
						r.via = append(r.via, g)
					}
				}
				r.routes, r.cvia = nil, nil
				if !r.gateway {
					for i, rt := range routeUniverse {
						if d&(1<<i) != 0 {
							r.routes = append(r.routes, rt)
						}
					}
					for i, g := range clientUniverse {
						if e&(1<<i) != 0 {
							r.cvia = append(r.cvia, g)
						}
					}
				}
				r.swap(live, grants, members)
				switch {
				case !live:
					flt.Swap(nil)
				case r.gateway:
					flt.Swap(withMembers(gatewayView(gateway{policy: pol, via: r.via}, "10.0.0.0/8", "192.168.1.128/25"), members...))
				default:
					flt.Swap(withMembers(clientView(client{policy: pol, via: r.cvia}, r.routes...), members...))
				}
			case 1, 2:
				protos := []uint8{protoTCP, protoUDP, protoICMPv6}
				proto := protos[int(a)%len(protos)]
				node := state.FID(b%6 + 1)
				member := node == memberA || node == memberB
				sport, dport := fuzzPorts[int(c)%len(fuzzPorts)], fuzzPorts[int(d)%len(fuzzPorts)]
				reply := e&1 != 0 && proto == protoICMPv6
				if proto == protoICMPv6 {
					dport = sport
				}
				v6 := e&2 == 0 || proto == protoICMPv6 || member
				peerAddr, meAddr := addr(node), addr(me)
				if member {
					peerAddr = memberAddr(node)
				} else if !v6 {
					peerAddr, meAddr = v4(node), v4(me)
				}
				if op == 1 {
					pkt := build(proto, peerAddr, meAddr, sport, dport, reply, v6)
					if e>>2%4 == 3 {
						want := r.inbound(v6, node, node, proto, sport, dport, reply)
						if got := flt.Received(pkt); got != want {
							t.Fatalf("received from %d, proto %d %d→%d: got %v, want %v", node, proto, sport, dport, got, want)
						}
						break
					}
					peer := state.FID(e>>2%4 + 1)
					if member {
						peer = []state.FID{node, memberA + memberB - node, 1}[e>>2%4]
					}
					want := r.inbound(v6, peer, node, proto, sport, dport, reply)
					if got := flt.Inbound(pkt, fid(peer), slotOf(flt, peer)); got != want {
						t.Fatalf("inbound from %d via %d, proto %d %d→%d: got %v, want %v", node, peer, proto, sport, dport, got, want)
					}
				} else {
					want := r.outbound(v6, node, proto, sport, dport, reply)
					if got := flt.Outbound(build(proto, meAddr, peerAddr, sport, dport, reply, v6)); got != want {
						t.Fatalf("outbound to %d, proto %d %d→%d: got %v, want %v", node, proto, sport, dport, got, want)
					}
				}
			case 3, 4:
				protos := []uint8{protoTCP, protoUDP, protoICMP}
				proto := protos[int(a)%len(protos)]
				node := state.FID(b%4 + 1)
				target := int(e>>1) % len(lanTargets)
				cport, tport := fuzzPorts[int(c)%len(fuzzPorts)]+1000, []uint16{443, 53, 22}[int(d)%3]
				if proto == protoICMP {
					tport = cport
				}
				reply := e&1 != 0 && proto == protoICMP
				lan := ip(lanTargets[target])
				if op == 3 {
					want := r.forwardIn(node, target, proto, cport, tport, reply)
					if got := flt.Received(build(proto, v4(node), lan, cport, tport, reply, false)); got != want {
						t.Fatalf("forward from %d to %s, proto %d %d→%d: got %v, want %v", node, lanTargets[target], proto, cport, tport, got, want)
					}
				} else {
					want := r.forwardOut(node, target, proto, cport, tport, reply)
					if got := flt.Outbound(build(proto, lan, v4(node), tport, cport, reply, false)); got != want {
						t.Fatalf("LAN %s to %d, proto %d %d→%d: got %v, want %v", lanTargets[target], node, proto, tport, cport, got, want)
					}
				}
			case 5, 6:
				protos := []uint8{protoTCP, protoUDP, protoICMP}
				proto := protos[int(a)%len(protos)]
				target := int(b) % len(lanTargets)
				lport, tport := fuzzPorts[int(c)%len(fuzzPorts)]+2000, []uint16{443, 53, 22}[int(d)%3]
				if proto == protoICMP {
					tport = lport
				}
				reply := e&1 != 0 && proto == protoICMP
				lan := ip(lanTargets[target])
				if op == 5 {
					want := r.routedOut(target, proto, lport, tport, reply)
					if got := flt.Outbound(build(proto, v4(me), lan, lport, tport, reply, false)); got != want {
						t.Fatalf("routed to %s, proto %d %d→%d: got %v, want %v", lanTargets[target], proto, lport, tport, got, want)
					}
					break
				}
				pkt := build(proto, lan, v4(me), tport, lport, reply, false)
				if e>>1%4 == 3 {
					want := r.routedIn(0, false, target, proto, lport, tport, reply)
					if got := flt.Received(pkt); got != want {
						t.Fatalf("routed reply from %s, proto %d: got %v, want %v", lanTargets[target], proto, got, want)
					}
					break
				}
				peer := state.FID(e>>1%4 + 1)
				want := r.routedIn(peer, true, target, proto, lport, tport, reply)
				if got := flt.from(pkt, peer); got != want {
					t.Fatalf("routed reply from %s via %d, proto %d: got %v, want %v", lanTargets[target], peer, proto, got, want)
				}
			}
			if flt.Len() != len(r.flows)+len(r.fwd)+len(r.routed) {
				t.Fatalf("%d flows, reference %d + %d + %d", flt.Len(), len(r.flows), len(r.fwd), len(r.routed))
			}
		}
	})
}

func FuzzParse(f *testing.F) {
	f.Add(ip6(addr(1), addr(me), protoTCP, ports(5000, 22)))
	f.Add(ip4(v4(1), v4(me), protoUDP, ports(4000, 53)))
	f.Add(ip6(addr(3), addr(me), protoICMPv6, echo(128, 7)))
	f.Add(ip4(v4(3), v4(me), protoICMP, echo(0, 7)))
	f.Fuzz(func(t *testing.T, b []byte) {
		var p packet
		if !parse(b, &p) {
			return
		}
		switch b[0] >> 4 {
		case 4:
			fo := binary.BigEndian.Uint16(b[6:8])
			if len(b) < 20 || !v4mapped(&p.src) || !v4mapped(&p.dst) || (fo&0x1fff != 0) != (p.frag == later) || fo&0x3fff == 0 && p.frag != whole {
				t.Fatal("an IPv4 packet that should be refused")
			}
		case 6:
			if len(b) < 40 || v4mapped(&p.src) || v4mapped(&p.dst) {
				t.Fatal("an IPv6 packet that should be refused")
			}
		default:
			t.Fatal("another IP version accepted")
		}
		if p.frag == later {
			return
		}
		switch p.proto {
		case protoTCP, protoUDP:
			if p.sport == 0 || p.dport == 0 {
				t.Fatal("port 0 accepted")
			}
		case protoICMP, protoICMPv6:
			if (p.proto == protoICMP) != (b[0]>>4 == 4) {
				t.Fatal("an ICMP packet of the wrong family")
			}
			if p.err {
				if p.frag != whole || p.in.proto != protoTCP && p.in.proto != protoUDP && p.in.proto != p.proto {
					t.Fatal("an ICMP error about something else than a flow")
				}
			} else if p.request == p.reply {
				t.Fatal("an ICMP packet of the wrong kind")
			}
		default:
			t.Fatalf("protocol %d accepted", p.proto)
		}
	})
}
