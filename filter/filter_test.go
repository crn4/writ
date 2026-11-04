package filter

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type grant struct {
	src, dst state.FID
	proto    uint8
	port     uint16
}

type policy map[grant]bool

func (p policy) Permitted(src, dst state.FID, proto uint8, port uint16) bool {
	return p[grant{src, dst, proto, port}] || p[grant{src, dst, proto, 0}] && proto != protoTCP && proto != protoUDP
}

func (p policy) PermittedVia(src, gw state.FID, a *[16]byte, size uint8, proto uint8, port uint16) bool {
	return false
}

type viaGrant struct {
	src    state.FID
	prefix op.Prefix
	proto  uint8
	port   uint16
}

type gateway struct {
	policy
	via []viaGrant
}

func (g gateway) PermittedVia(src, gw state.FID, a *[16]byte, size uint8, proto uint8, port uint16) bool {
	for _, v := range g.via {
		p := v.prefix
		if v.src == src && gw == me && p.Size == size && v.proto == proto && (v.port == 0 || v.port == port) && within(&p, a) {
			return true
		}
	}
	return false
}

func within(p *op.Prefix, a *[16]byte) bool {
	for i := range int(p.Bits) {
		if (p.Addr[i/8]^a[i/8])&(0x80>>(i%8)) != 0 {
			return false
		}
	}
	return true
}

type peers map[[16]byte]state.FID

func (p peers) Peer(a *[16]byte) (state.FID, int, bool) {
	f, ok := p[*a]
	return f, int(f) - 1, ok
}

func (p peers) Count() int { return 3 }

func (p peers) Nodes() int { return 3 }

func (f *Filter) from(b []byte, n state.FID) bool { return f.Inbound(b, n, int(n)-1) }

func (p peers) Via(a *[16]byte) (state.FID, int, bool) { return 0, 0, false }

func addr(n state.FID) [16]byte { return [16]byte{0xfd, 15: byte(n)} }

func v4(n state.FID) [16]byte { return [16]byte{10: 0xff, 11: 0xff, 12: 100, 13: 64, 15: byte(n)} }

const me state.FID = 9

func view(p policy) *View {
	ps := peers{}
	for _, n := range []state.FID{1, 2, 3} {
		ps[addr(n)], ps[v4(n)] = n, n
	}
	return &View{Policy: p, Peers: ps, Self: me, Addrs: [][16]byte{addr(me), v4(me)}}
}

func ip6(src, dst [16]byte, proto uint8, l4 []byte) []byte {
	b := make([]byte, 40+len(l4))
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:6], uint16(len(l4)))
	b[6], b[7] = proto, 64
	copy(b[8:24], src[:])
	copy(b[24:40], dst[:])
	copy(b[40:], l4)
	return b
}

func ip4(src, dst [16]byte, proto uint8, l4 []byte) []byte {
	b := make([]byte, 20+len(l4))
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[8], b[9] = 64, proto
	copy(b[12:16], src[12:])
	copy(b[16:20], dst[12:])
	copy(b[20:], l4)
	return b
}

func ports(sport, dport uint16) []byte {
	l4 := make([]byte, 20)
	binary.BigEndian.PutUint16(l4[0:2], sport)
	binary.BigEndian.PutUint16(l4[2:4], dport)
	return l4
}

func echo(typ uint8, id uint16) []byte {
	l4 := make([]byte, 8)
	l4[0] = typ
	binary.BigEndian.PutUint16(l4[4:6], id)
	return l4
}

func newFilter(t testing.TB, capacity int) (*Filter, *int64) {
	return newLimited(t, capacity, capacity)
}

func newLimited(t testing.TB, capacity, perPeer int) (*Filter, *int64) {
	t.Helper()
	clock := new(int64)
	f, err := New(Config{Capacity: capacity, PerPeer: perPeer, IdleTCP: time.Hour, IdleUDP: time.Minute, IdleICMP: time.Second,
		Fragments: 64, FragPeer: 8, FragIdle: 5 * time.Second},
		func() int64 { return *clock })
	if err != nil {
		t.Fatal(err)
	}
	return f, clock
}

func TestFilterRules(t *testing.T) {
	ssh := grant{1, me, protoTCP, 22}
	web := grant{me, 2, protoTCP, 443}
	ping := grant{3, me, protoICMPv6, 0}
	pingOut := grant{me, 1, protoICMPv6, 0}
	f, _ := newFilter(t, 64)
	if f.from(ip6(addr(1), addr(me), protoTCP, ports(5000, 22)), 1) {
		t.Fatal("accepted before any view")
	}
	f.Swap(view(policy{ssh: true, web: true, ping: true, pingOut: true}))
	for _, c := range []struct {
		name string
		ok   bool
		do   func() bool
	}{
		{"permitted inbound", true, func() bool { return f.from(ip6(addr(1), addr(me), protoTCP, ports(5000, 22)), 1) }},
		{"reply on it", true, func() bool { return f.Outbound(ip6(addr(me), addr(1), protoTCP, ports(22, 5000))) }},
		{"other port", false, func() bool { return f.from(ip6(addr(1), addr(me), protoTCP, ports(5000, 23)), 1) }},
		{"other protocol", false, func() bool { return f.from(ip6(addr(1), addr(me), protoUDP, ports(5000, 22)), 1) }},
		{"another node's address", false, func() bool { return f.from(ip6(addr(1), addr(me), protoTCP, ports(5001, 22)), 2) }},
		{"not to me", false, func() bool { return f.from(ip6(addr(1), addr(2), protoTCP, ports(5002, 22)), 1) }},
		{"not permitted the other way", false, func() bool { return f.Outbound(ip6(addr(me), addr(1), protoTCP, ports(6000, 22))) }},
		{"unsolicited reply", false, func() bool { return f.from(ip6(addr(2), addr(me), protoTCP, ports(443, 7000)), 2) }},
		{"permitted outbound", true, func() bool { return f.Outbound(ip6(addr(me), addr(2), protoTCP, ports(7000, 443))) }},
		{"its reply", true, func() bool { return f.from(ip6(addr(2), addr(me), protoTCP, ports(443, 7000)), 2) }},
		{"reply from another peer key", false, func() bool { return f.from(ip6(addr(2), addr(me), protoTCP, ports(443, 7000)), 3) }},
		{"spoofed own address", false, func() bool { return f.Outbound(ip6(addr(1), addr(2), protoTCP, ports(7001, 443))) }},
		{"received from a peer's address", true, func() bool { return f.Received(ip6(addr(1), addr(me), protoTCP, ports(5100, 22))) }},
		{"received, not permitted", false, func() bool { return f.Received(ip6(addr(2), addr(me), protoTCP, ports(5100, 22))) }},
		{"received from no peer", false, func() bool { return f.Received(ip6(addr(7), addr(me), protoTCP, ports(5100, 22))) }},
		{"ping", true, func() bool { return f.from(ip6(addr(3), addr(me), protoICMPv6, echo(128, 7)), 3) }},
		{"its echo reply", true, func() bool { return f.Outbound(ip6(addr(me), addr(3), protoICMPv6, echo(129, 7))) }},
		{"echo reply without a request", false, func() bool { return f.from(ip6(addr(3), addr(me), protoICMPv6, echo(129, 8)), 3) }},
		{"ICMP that is not echo", false, func() bool { return f.from(ip6(addr(3), addr(me), protoICMPv6, echo(1, 9)), 3) }},
		{"ICMPv4 inside IPv6", false, func() bool { return f.from(ip6(addr(3), addr(me), protoICMP, echo(8, 9)), 3) }},
		{"IPv6 with v4-mapped addresses", false, func() bool { return f.from(ip6(v4(1), v4(me), protoTCP, ports(5000, 22)), 1) }},
		{"a second request on the ping", false, func() bool { return f.Outbound(ip6(addr(me), addr(3), protoICMPv6, echo(128, 7))) }},
		{"our ping out", true, func() bool { return f.Outbound(ip6(addr(me), addr(1), protoICMPv6, echo(128, 11))) }},
		{"its reply in", true, func() bool { return f.from(ip6(addr(1), addr(me), protoICMPv6, echo(129, 11)), 1) }},
		{"a request back on our ping", false, func() bool { return f.from(ip6(addr(1), addr(me), protoICMPv6, echo(128, 11)), 1) }},
		{"unknown node", false, func() bool { return f.from(ip6(addr(7), addr(me), protoTCP, ports(5000, 22)), 7) }},
	} {
		if c.do() != c.ok {
			t.Errorf("%s: got %v", c.name, !c.ok)
		}
	}
}

func TestFilterIPv4(t *testing.T) {
	f, _ := newFilter(t, 64)
	f.Swap(view(policy{{1, me, protoUDP, 53}: true}))
	if !f.from(ip4(v4(1), v4(me), protoUDP, ports(4000, 53)), 1) || !f.Outbound(ip4(v4(me), v4(1), protoUDP, ports(53, 4000))) {
		t.Fatal("permitted IPv4 flow")
	}
	ext := ip6(addr(1), addr(me), 0, ports(4002, 53))
	if f.from(ext, 1) || f.from(nil, 1) || f.from([]byte{0x45}, 1) {
		t.Fatal("an extension header or a short packet passed")
	}
}

func TestFilterSwapRechecks(t *testing.T) {
	ssh := grant{1, me, protoTCP, 22}
	web := grant{me, 2, protoTCP, 443}
	f, _ := newFilter(t, 64)
	f.Swap(view(policy{ssh: true, web: true}))
	f.from(ip6(addr(1), addr(me), protoTCP, ports(5000, 22)), 1)
	f.Outbound(ip6(addr(me), addr(2), protoTCP, ports(7000, 443)))
	if f.Len() != 2 {
		t.Fatalf("%d flows", f.Len())
	}
	f.Swap(view(policy{web: true}))
	if f.from(ip6(addr(1), addr(me), protoTCP, ports(5000, 22)), 1) || f.Outbound(ip6(addr(me), addr(1), protoTCP, ports(22, 5000))) {
		t.Fatal("a revoked inbound flow kept passing")
	}
	if !f.from(ip6(addr(2), addr(me), protoTCP, ports(443, 7000)), 2) {
		t.Fatal("a still permitted outbound flow was closed")
	}
	f.Swap(view(policy{ssh: true, {2, me, protoTCP, 7000}: true}))
	if f.Len() != 0 {
		t.Fatal("an outbound flow survived the revocation of its own direction")
	}
	if !f.from(ip6(addr(1), addr(me), protoTCP, ports(5000, 22)), 1) || f.Len() != 1 {
		t.Fatal("the permitted flow did not open")
	}
	f.from(ip4(v4(1), v4(me), protoTCP, ports(5000, 22)), 1)
	moved := view(policy{ssh: true})
	moved.Addrs = moved.Addrs[:1]
	f.Swap(moved)
	if f.Len() != 1 || f.from(ip4(v4(1), v4(me), protoTCP, ports(5000, 22)), 1) {
		t.Fatal("a flow to an address the node no longer has was kept")
	}
	f.Swap(nil)
	if f.from(ip6(addr(1), addr(me), protoTCP, ports(5000, 22)), 1) || f.Len() != 0 {
		t.Fatal("a stale filter passed a packet or kept a flow")
	}
}

func TestFilterCapacityAndSweep(t *testing.T) {
	f, clock := newFilter(t, 64)
	f.Swap(view(policy{{1, me, protoUDP, 53}: true}))
	accepted := 0
	for i := range 200 {
		if f.from(ip6(addr(1), addr(me), protoUDP, ports(uint16(1000+i), 53)), 1) {
			accepted++
		}
	}
	if accepted == 200 || accepted > 64 || f.Len() != accepted {
		t.Fatalf("%d flows accepted into 64 slots", accepted)
	}
	if !f.from(ip6(addr(1), addr(me), protoUDP, ports(1000, 53)), 1) {
		t.Fatal("an existing flow was refused when full")
	}
	*clock += int64(30 * time.Second)
	f.from(ip6(addr(1), addr(me), protoUDP, ports(1000, 53)), 1)
	*clock += int64(45 * time.Second)
	f.Sweep()
	if f.Len() != 1 {
		t.Fatalf("%d flows after the sweep, want the one in use", f.Len())
	}
}

func TestNewRefuses(t *testing.T) {
	now := func() int64 { return 0 }
	good := Config{Capacity: 64, PerPeer: 8, IdleTCP: 1, IdleUDP: 1, IdleICMP: 1, Fragments: 64, FragPeer: 8, FragIdle: 1}
	for _, edit := range []func(*Config){
		func(c *Config) { c.Capacity = 100 },
		func(c *Config) { c.Capacity = 32 },
		func(c *Config) { c.IdleTCP = 0 },
		func(c *Config) { c.PerPeer = 0 },
		func(c *Config) { c.PerPeer = 65 },
		func(c *Config) { c.Fragments = 100 },
		func(c *Config) { c.Fragments = 2 },
		func(c *Config) { c.FragPeer = 0 },
		func(c *Config) { c.FragPeer = 65 },
		func(c *Config) { c.FragIdle = 0 },
	} {
		c := good
		edit(&c)
		if _, err := New(c, now); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
	if _, err := New(good, now); err != nil {
		t.Fatal(err)
	}
	if _, err := New(good, nil); err == nil {
		t.Error("no clock accepted")
	}
}

func TestPerPeerLimit(t *testing.T) {
	f, clock := newLimited(t, 1024, 5)
	f.Swap(view(policy{{1, me, protoUDP, 53}: true, {2, me, protoUDP, 53}: true}))
	opened := 0
	for i := range 20 {
		if f.from(ip6(addr(1), addr(me), protoUDP, ports(uint16(2000+i), 53)), 1) {
			opened++
		}
	}
	if opened != 5 {
		t.Fatalf("peer 1 opened %d flows with a limit of 5", opened)
	}
	if !f.from(ip6(addr(2), addr(me), protoUDP, ports(2000, 53)), 2) {
		t.Fatal("another peer was refused")
	}
	f.Swap(view(policy{{1, me, protoUDP, 53}: true}))
	if f.Len() != 5 || f.from(ip6(addr(1), addr(me), protoUDP, ports(3000, 53)), 1) {
		t.Fatal("the limit was not recounted after a new view")
	}
	*clock += int64(2 * time.Minute)
	f.Sweep()
	if f.Len() != 0 || !f.from(ip6(addr(1), addr(me), protoUDP, ports(3000, 53)), 1) {
		t.Fatal("the sweep did not give the peer its quota back")
	}
}

func TestPacketPathDoesNotAllocate(t *testing.T) {
	f, _ := newFilter(t, 1024)
	f.Swap(view(policy{{1, me, protoTCP, 22}: true}))
	first := ip6(addr(1), addr(me), protoTCP, ports(5000, 22))
	if !f.from(first, 1) {
		t.Fatal("refused")
	}
	reply := ip6(addr(me), addr(1), protoTCP, ports(22, 5000))
	if n := testing.AllocsPerRun(1000, func() { f.from(first, 1); f.Outbound(reply) }); n != 0 {
		t.Fatalf("%v allocations per packet", n)
	}
}

func BenchmarkInboundEstablished(b *testing.B) {
	f, _ := newFilter(b, 1<<16)
	f.Swap(view(policy{{1, me, protoTCP, 22}: true}))
	pkt := ip6(addr(1), addr(me), protoTCP, ports(5000, 22))
	f.from(pkt, 1)
	b.ReportAllocs()
	for b.Loop() {
		f.from(pkt, 1)
	}
}

func BenchmarkReceivedEstablished(b *testing.B) {
	f, _ := newFilter(b, 1<<16)
	f.Swap(view(policy{{1, me, protoTCP, 22}: true}))
	pkt := ip6(addr(1), addr(me), protoTCP, ports(5000, 22))
	f.Received(pkt)
	b.ReportAllocs()
	for b.Loop() {
		f.Received(pkt)
	}
}

func BenchmarkInboundFirst(b *testing.B) {
	f, _ := newFilter(b, 1<<16)
	f.Swap(view(policy{{1, me, protoTCP, 22}: true}))
	pkt := ip6(addr(1), addr(me), protoTCP, ports(5000, 22))
	b.ReportAllocs()
	i := 0
	for b.Loop() {
		binary.BigEndian.PutUint16(pkt[40:42], uint16(1+i%30000))
		f.from(pkt, 1)
		if i++; i%30000 == 0 {
			v := f.view.Load()
			f.Swap(nil)
			f.Swap(v)
		}
	}
}

func TestHashSpreadsShards(t *testing.T) {
	f, _ := newFilter(t, 64)
	var counts [shardCount]int
	const n = 16000
	for i := range n {
		k := key{local: addr(me), remote: addr(state.FID(1 + i%3)), proto: protoTCP, lport: 22, rport: uint16(1024 + i)}
		counts[hash(f.seed, &k)>>60]++
	}
	for i, c := range counts {
		if c < n/shardCount/2 || c > n/shardCount*2 {
			t.Fatalf("shard %d holds %d of %d keys", i, c, n)
		}
	}
	a, b := key{local: addr(me), remote: addr(1), proto: protoTCP, lport: 22, rport: 5000}, key{local: addr(1), remote: addr(me), proto: protoTCP, lport: 5000, rport: 22}
	if hash(f.seed, &a) == hash(f.seed, &b) {
		t.Fatal("swapped addresses hash alike")
	}
}

func TestHashHasNoKeylessZero(t *testing.T) {
	f, _ := newFilter(t, 64)
	for _, word := range []int{0, 1, 2, 3} {
		seen := map[uint64]bool{}
		for i := range 64 {
			k := key{local: addr(me), remote: addr(1), proto: protoUDP, lport: 53, rport: 5000}
			for _, c := range []uint64{k1, k2, k3, k4, 0} {
				w := &k.local
				if word >= 2 {
					w = &k.remote
				}
				binary.LittleEndian.PutUint64(w[8*(word%2):], c)
				other := 8 * (1 - word%2)
				binary.LittleEndian.PutUint64(w[other:], uint64(i))
				seen[hash(f.seed, &k)] = true
			}
		}
		if len(seen) < 64*5-1 {
			t.Fatalf("word %d: %d distinct hashes of %d keys", word, len(seen), 64*5)
		}
	}
}
