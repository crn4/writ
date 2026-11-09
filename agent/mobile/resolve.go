package mobile

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/agent/dnsd"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

const (
	protoUDP   = 17
	ipv4Header = 20
	ipv6Header = 40
	udpHeader  = 8
	dnsPort    = 53
	firstPort  = 49152
)

type upstream struct {
	servers  []netip.Addr
	prefixes []op.Prefix
	src      netip.Addr
}

type inflight struct {
	id      uint16
	query   []byte
	servers []netip.Addr
	limit   int
	done    chan []byte
}

type resolver struct {
	ctx      context.Context
	virtual  [16]byte
	zone     []byte
	network  params.ULA
	table    atomic.Pointer[dns.Table]
	up       atomic.Pointer[upstream]
	tap      *tap
	wait     time.Duration
	timeout  time.Duration
	fallback []netip.AddrPort
	slots    chan struct{}
	waiting  atomic.Int32
	mu       sync.Mutex
	pending  map[uint16]*inflight
	stats    relayStats
}

type relayStats struct {
	asked, answered, late atomic.Uint64
	lastMS, lateAt        atomic.Int64
}

type GatewayDNS struct {
	Asked    uint64 `json:"asked"`
	Answered uint64 `json:"answered"`
	Late     uint64 `json:"late"`
	LastMS   int64  `json:"last_ms"`
	LateAt   int64  `json:"late_at,omitempty"`
}

func (r *resolver) gatewayStats() *GatewayDNS {
	s := &r.stats
	g := &GatewayDNS{Answered: s.answered.Load(), Late: s.late.Load(), LastMS: s.lastMS.Load(), LateAt: s.lateAt.Load()}
	if g.Asked = s.asked.Load(); g.Asked == 0 {
		return nil
	}
	return g
}

func VirtualDNS(network params.ULA) netip.Addr {
	var a [16]byte
	copy(a[:], network[:])
	a[15] = dnsPort
	return netip.AddrFrom16(a)
}

func newResolver(ctx context.Context, network params.ULA, name []byte, s *Settings) *resolver {
	r := &resolver{ctx: ctx, zone: dns.Zone(name), network: network, wait: time.Duration(s.DNSWait), timeout: time.Duration(s.DNSTimeout),
		slots: make(chan struct{}, s.DNSInflight), pending: map[uint16]*inflight{}}
	r.virtual = VirtualDNS(network).As16()
	for _, f := range s.DNSFallback {
		a, _ := parseResolver(f)
		r.fallback = append(r.fallback, a)
	}
	return r
}

func parseResolver(s string) (netip.AddrPort, error) {
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		return netip.AddrPortFrom(a.Unmap(), dnsPort), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Addr().Zone() != "" || ap.Port() == 0 {
		return netip.AddrPort{}, ErrSettings
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}

func (r *resolver) attach(t *tap) { r.tap = t }

func (r *resolver) chosen(a netip.Addr) bool {
	up := r.up.Load()
	if r.inside(a) {
		return true
	}
	if up == nil || !a.Is4() {
		return false
	}
	addr := op.Address{Size: 4}
	b := a.As4()
	copy(addr.Addr[:], b[:])
	for i := range up.prefixes {
		if addr.In(&up.prefixes[i]) {
			return true
		}
	}
	return false
}

func (r *resolver) inside(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return b[0] == 100 && b[1]&0xc0 == 64
	}
	b := a.As16()
	return [6]byte(b[:6]) == r.network
}

func (r *resolver) mode() (string, []string) {
	up := r.up.Load()
	if up == nil || len(up.servers) == 0 {
		return "server", nil
	}
	out := make([]string, len(up.servers))
	for i, a := range up.servers {
		out[i] = a.String()
	}
	return "gateway", out
}

func gatewayDNS(s *state.State, t *access.Table, c *dataplane.Config, choice []dataplane.Choice) *upstream {
	if !c.HasIPv4 || len(choice) == 0 {
		return nil
	}
	up := &upstream{src: netip.AddrFrom4(c.IPv4)}
	states := c.Explain(s, t, choice)
	for i := range choice {
		if states[i] != dataplane.ChoiceInForce {
			continue
		}
		kid, ok := s.KeyByID(choice[i].Gateway)
		if !ok || s.Key(kid).Role != state.RoleNode {
			continue
		}
		gw := state.FID(s.Key(kid).Owner)
		up.prefixes = append(up.prefixes, choice[i].Prefix)
		for j := range s.Facts() {
			f := state.FID(j)
			if s.Fact(f).Kind != state.FactRoute || s.Attached(f).Node != gw || !s.FactInForce(f, t.Time()) {
				continue
			}
			ds := s.RouteDNS(f)
			for d := ds.Cursor(); d.Next(); {
				a := d.Address()
				addr := netip.AddrFrom4([4]byte(a.Addr[:4]))
				if a.Size != 4 || !a.In(&choice[i].Prefix) || slices.Contains(up.servers, addr) || len(up.servers) == op.MaxDNS ||
					!t.PermittedVia(c.Self, gw, &a.Addr, 4, protoUDP, dnsPort) {
					continue
				}
				up.servers = append(up.servers, addr)
			}
		}
	}
	return up
}

func (r *resolver) fromSystem(p []byte) bool {
	if len(p) < ipv6Header+udpHeader || p[0]>>4 != 6 || p[6] != protoUDP || [16]byte(p[24:40]) != r.virtual ||
		binary.BigEndian.Uint16(p[42:]) != dnsPort {
		return false
	}
	n := int(binary.BigEndian.Uint16(p[44:]))
	if n < udpHeader+12 || ipv6Header+n > len(p) || n-udpHeader > dnsd.MaxQuery {
		return true
	}
	client := netip.AddrPortFrom(netip.AddrFrom16([16]byte(p[8:24])), binary.BigEndian.Uint16(p[40:]))
	select {
	case r.slots <- struct{}{}:
	default:
		return true
	}
	q := slices.Clone(p[ipv6Header+udpHeader : ipv6Header+n])
	if dns.Local(r.zone, q) {
		r.local(q, client)
		<-r.slots
		return true
	}
	go func() {
		defer func() { <-r.slots }()
		r.resolve(q, client)
	}()
	return true
}

func (r *resolver) local(q []byte, client netip.AddrPort) {
	var out [dns.MaxReply]byte
	if reply := dns.Respond(r.table.Load(), r.zone, q, out[:]); reply != nil {
		r.tap.deliver(udp6(r.virtual, client, reply))
	}
}

func (r *resolver) resolve(q []byte, client netip.AddrPort) {
	up := r.up.Load()
	gateway := up != nil && len(up.servers) > 0
	relayed := gateway && dns.Relayable(q)
	var reply []byte
	if relayed {
		reply = r.relay(q, up)
	}
	if reply == nil && dns.Forwardable(q) {
		if reply = r.public(q); relayed && dns.Negative(reply) {
			reply = nil
		}
	}
	if reply != nil {
		r.answer(q, reply, client)
		return
	}
	if !gateway && !dns.Forwardable(q) {
		r.local(q, client)
		return
	}
	var out [dns.MaxReply]byte
	if fail := dns.ServFail(q, out[:]); fail != nil {
		r.tap.deliver(udp6(r.virtual, client, fail))
	}
}

func random16() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func (r *resolver) relay(q []byte, up *upstream) []byte {
	p := &inflight{id: random16(), query: slices.Clone(q), servers: up.servers, limit: dns.ReplySize(q), done: make(chan []byte, 1)}
	binary.BigEndian.PutUint16(p.query, p.id)
	dns.Clamp(p.query)
	r.stats.asked.Add(1)
	r.mu.Lock()
	port := uint16(0)
	for range 8 {
		c := firstPort + random16()%(65536-firstPort)
		if _, taken := r.pending[c]; !taken {
			port = c
			break
		}
	}
	if port == 0 {
		r.mu.Unlock()
		r.unsent()
		return nil
	}
	r.pending[port] = p
	r.waiting.Add(1)
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.pending, port)
		r.waiting.Add(-1)
		r.mu.Unlock()
	}()
	sent := false
	for _, s := range up.servers {
		sent = r.tap.inject(udp4(up.src, s, port, dnsPort, p.query)) || sent
	}
	if !sent {
		r.unsent()
		return nil
	}
	start := time.Now()
	t := time.NewTimer(r.wait)
	defer t.Stop()
	select {
	case reply := <-p.done:
		r.stats.lastMS.Store(time.Since(start).Milliseconds())
		r.stats.answered.Add(1)
		return reply
	case <-t.C:
		r.stats.lateAt.Store(time.Now().Unix())
		r.stats.late.Add(1)
	case <-r.ctx.Done():
	}
	return nil
}

func (r *resolver) unsent() {
	r.stats.lateAt.Store(time.Now().Unix())
	r.stats.late.Add(1)
}

func (r *resolver) fromTunnel(p []byte) bool {
	if r.waiting.Load() == 0 || len(p) < ipv4Header+udpHeader || p[0]>>4 != 4 || p[9] != protoUDP {
		return false
	}
	ihl := int(p[0]&0xf) * 4
	if ihl < ipv4Header || len(p) < ihl+udpHeader || binary.BigEndian.Uint16(p[6:])&0x3fff != 0 || binary.BigEndian.Uint16(p[ihl:]) != dnsPort {
		return false
	}
	up := r.up.Load()
	if up == nil || netip.AddrFrom4([4]byte(p[16:20])) != up.src {
		return false
	}
	n := int(binary.BigEndian.Uint16(p[ihl+4:]))
	if n < udpHeader+12 || ihl+n > len(p) {
		return false
	}
	reply := p[ihl+udpHeader : ihl+n]
	src := netip.AddrFrom4([4]byte(p[12:16]))
	r.mu.Lock()
	w, ok := r.pending[binary.BigEndian.Uint16(p[ihl+2:])]
	r.mu.Unlock()
	if !ok || !slices.Contains(w.servers, src) || binary.BigEndian.Uint16(reply) != w.id || reply[2]&0x80 == 0 || !dns.SameQuestion(w.query, reply) {
		return false
	}
	if len(reply) <= w.limit {
		select {
		case w.done <- slices.Clone(reply):
		default:
		}
	}
	return true
}

func (r *resolver) public(q []byte) []byte {
	for _, to := range r.fallback {
		if r.ctx.Err() != nil {
			return nil
		}
		if reply := r.ask(q, to); reply != nil {
			return reply
		}
	}
	return nil
}

func (r *resolver) ask(q []byte, to netip.AddrPort) []byte {
	out := slices.Clone(q)
	id := random16()
	binary.BigEndian.PutUint16(out, id)
	dns.Clamp(out)
	ctx, cancel := context.WithTimeout(r.ctx, r.timeout)
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", to.String())
	if err != nil {
		return nil
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	if _, err := c.Write(out); err != nil {
		return nil
	}
	limit := dns.ReplySize(q)
	buf := make([]byte, dns.UDPSize+1)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil
		}
		reply := buf[:n]
		if n >= 12 && binary.BigEndian.Uint16(reply) == id && reply[2]&0x80 != 0 && dns.SameQuestion(out, reply) {
			if n > limit || dns.Unsafe(reply, r.chosen) {
				return nil
			}
			return slices.Clone(reply)
		}
	}
}

func (r *resolver) answer(q, reply []byte, client netip.AddrPort) {
	if dns.Rebinds(reply, r.inside) {
		var out [dns.MaxReply]byte
		if reply = dns.ServFail(q, out[:]); reply == nil {
			return
		}
	} else {
		copy(reply[:2], q[:2])
	}
	r.tap.deliver(udp6(r.virtual, client, reply))
}

func udp4(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	n := ipv4Header + udpHeader + len(payload)
	p := make([]byte, n)
	p[0], p[8], p[9] = 0x45, 64, protoUDP
	binary.BigEndian.PutUint16(p[2:], uint16(n))
	binary.BigEndian.PutUint16(p[4:], random16())
	binary.BigEndian.PutUint16(p[6:], 0x4000)
	s, d := src.As4(), dst.As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	binary.BigEndian.PutUint16(p[10:], ^fold16(sum(0, p[:ipv4Header])))
	u := p[ipv4Header:]
	binary.BigEndian.PutUint16(u[0:], sport)
	binary.BigEndian.PutUint16(u[2:], dport)
	binary.BigEndian.PutUint16(u[4:], uint16(udpHeader+len(payload)))
	copy(u[udpHeader:], payload)
	c := sum(sum(sum(0, s[:]), d[:]), u) + protoUDP + uint32(len(u))
	ck := ^fold16(c)
	if ck == 0 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], ck)
	return p
}

func udp6(src [16]byte, to netip.AddrPort, payload []byte) []byte {
	n := udpHeader + len(payload)
	p := make([]byte, ipv6Header+n)
	p[0], p[6], p[7] = 0x60, protoUDP, 64
	binary.BigEndian.PutUint16(p[4:], uint16(n))
	d := to.Addr().As16()
	copy(p[8:24], src[:])
	copy(p[24:40], d[:])
	u := p[ipv6Header:]
	binary.BigEndian.PutUint16(u[0:], dnsPort)
	binary.BigEndian.PutUint16(u[2:], to.Port())
	binary.BigEndian.PutUint16(u[4:], uint16(n))
	copy(u[udpHeader:], payload)
	c := sum(sum(sum(0, src[:]), d[:]), u) + protoUDP + uint32(n)
	ck := ^fold16(c)
	if ck == 0 {
		ck = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:], ck)
	return p
}

func sum(acc uint32, b []byte) uint32 {
	for len(b) >= 2 {
		acc += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		acc += uint32(b[0]) << 8
	}
	return acc
}

func fold16(c uint32) uint16 {
	for c>>16 != 0 {
		c = c&0xffff + c>>16
	}
	return uint16(c)
}
