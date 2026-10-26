package filter

import (
	"encoding/binary"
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
	grants map[grant]bool
	live   bool
	flows  map[refKey]refFlow
}

func (r *reference) permitted(src, dst state.FID, proto uint8, port uint16) bool {
	if proto != protoTCP && proto != protoUDP {
		port = 0
	}
	return r.grants[grant{src, dst, proto, port}]
}

func (r *reference) swap(live bool, grants map[grant]bool) {
	r.live, r.grants = live, grants
	for k, fl := range r.flows {
		ok := live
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
	if !r.live || src != peer || src < 1 || src > 3 {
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
	if !r.live || dst < 1 || dst > 3 {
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
	default:
		l4 = ports(sport, dport)
	}
	if v6 {
		return ip6(src, dst, proto, l4)
	}
	return ip4(src, dst, proto, l4)
}

func FuzzFilter(f *testing.F) {
	f.Add([]byte{0, 0xff, 1, 1, 1, 0, 0, 0, 1, 2, 0, 1, 1, 2, 2, 1, 1, 0})
	f.Add([]byte{0, 0x3f, 2, 1, 1, 2, 2, 1, 1, 1, 0, 0, 0, 0x01, 1, 1, 0, 3, 3, 2, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		flt, _ := newFilter(t, 4096)
		r := &reference{flows: map[refKey]refFlow{}}
		for len(data) >= 6 && len(r.flows) < 1000 {
			op, a, b, c, d, e := data[0]%3, data[1], data[2], data[3], data[4], data[5]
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
				live := b%8 != 0
				r.swap(live, grants)
				if live {
					flt.Swap(view(pol))
				} else {
					flt.Swap(nil)
				}
			case 1, 2:
				protos := []uint8{protoTCP, protoUDP, protoICMPv6}
				proto := protos[int(a)%len(protos)]
				node := state.FID(b%4 + 1)
				sport, dport := fuzzPorts[int(c)%len(fuzzPorts)], fuzzPorts[int(d)%len(fuzzPorts)]
				reply := e&1 != 0 && proto == protoICMPv6
				if proto == protoICMPv6 {
					dport = sport
				}
				v6 := e&2 == 0 || proto == protoICMPv6
				peerAddr, meAddr := addr(node), addr(me)
				if !v6 {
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
					want := r.inbound(v6, peer, node, proto, sport, dport, reply)
					if got := flt.Inbound(pkt, peer); got != want {
						t.Fatalf("inbound from %d via %d, proto %d %d→%d: got %v, want %v", node, peer, proto, sport, dport, got, want)
					}
				} else {
					want := r.outbound(v6, node, proto, sport, dport, reply)
					if got := flt.Outbound(build(proto, meAddr, peerAddr, sport, dport, reply, v6)); got != want {
						t.Fatalf("outbound to %d, proto %d %d→%d: got %v, want %v", node, proto, sport, dport, got, want)
					}
				}
			}
			if flt.Len() != len(r.flows) {
				t.Fatalf("%d flows, reference %d", flt.Len(), len(r.flows))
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
			if len(b) < 20 || binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 || !v4mapped(&p.src) || !v4mapped(&p.dst) {
				t.Fatal("an IPv4 packet that should be refused")
			}
		case 6:
			if len(b) < 40 || v4mapped(&p.src) || v4mapped(&p.dst) {
				t.Fatal("an IPv6 packet that should be refused")
			}
		default:
			t.Fatal("another IP version accepted")
		}
		switch p.proto {
		case protoTCP, protoUDP:
			if p.sport == 0 || p.dport == 0 {
				t.Fatal("port 0 accepted")
			}
		case protoICMP, protoICMPv6:
			if (p.proto == protoICMP) != (b[0]>>4 == 4) || p.request == p.reply {
				t.Fatal("an ICMP packet of the wrong family or kind")
			}
		default:
			t.Fatalf("protocol %d accepted", p.proto)
		}
	})
}
