package filter

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/prefix"
	"github.com/crn4/writ/state"
)

var ErrConfig = errors.New("filter: invalid config")

const shardCount = 16

type Policy interface {
	Permitted(src, dst state.FID, proto uint8, port uint16) bool
	PermittedVia(src, gateway state.FID, addr *[16]byte, size uint8, proto uint8, port uint16) bool
}

type Peers interface {
	Peer(addr *[16]byte) (node state.FID, slot int, ok bool)
	Via(addr *[16]byte) (node state.FID, slot int, ok bool)
	Count() int
	Nodes() int
}

type Forward struct {
	blocked   *prefix.Trie
	connected *prefix.Trie
	routes    *prefix.Trie
}

type View struct {
	Policy  Policy
	Peers   Peers
	Self    state.FID
	Addrs   [][16]byte
	Forward *Forward
}

type Config struct {
	Capacity      int
	PerPeer       int
	IdleTCP       time.Duration
	IdleTCPClosed time.Duration
	IdleUDP       time.Duration
	IdleICMP      time.Duration
	Fragments     int
	FragPeer      int
	FragIdle      time.Duration
}

type key struct {
	local  [16]byte
	remote [16]byte
	proto  uint8
	lport  uint16
	rport  uint16
}

type flow struct {
	key    key
	node   state.FID
	slot   int32
	out    bool
	fwd    bool
	routed bool
	used   bool
	tcp    uint8
	last   int64
}

const (
	sentFIN uint8 = 1 << iota
	receivedFIN
	reset
)

func marks(flags uint8, sending bool) uint8 {
	var m uint8
	if flags&tcpRST != 0 {
		m |= reset
	}
	if flags&tcpFIN != 0 {
		if sending {
			m |= sentFIN
		} else {
			m |= receivedFIN
		}
	}
	return m
}

func (fl *flow) track(flags uint8, sending bool) {
	if flags&tcpSYN != 0 && fl.out == sending {
		fl.tcp = 0
	}
	fl.tcp |= marks(flags, sending)
}

func (fl *flow) closed() bool {
	return fl.tcp&reset != 0 || fl.tcp&(sentFIN|receivedFIN) == sentFIN|receivedFIN
}

type shard struct {
	mu    sync.Mutex
	slots []flow
	spare []flow
	n     int
	addr  [16]byte
	fam   [16]byte
}

type Filter struct {
	cfg    Config
	view   atomic.Pointer[View]
	sh     [shardCount]shard
	frags  fragments
	now    func() int64
	seed   *seeds
	counts []atomic.Int32
}

func New(cfg Config, now func() int64) (*Filter, error) {
	per := cfg.Capacity / shardCount
	if per < 4 || per&(per-1) != 0 || cfg.PerPeer < 1 || cfg.PerPeer > cfg.Capacity || cfg.IdleTCP <= 0 || cfg.IdleTCPClosed <= 0 || cfg.IdleUDP <= 0 ||
		cfg.IdleICMP <= 0 || cfg.Fragments < 4 || cfg.Fragments&(cfg.Fragments-1) != 0 || cfg.FragPeer < 1 || cfg.FragPeer > cfg.Fragments ||
		cfg.FragIdle <= 0 || now == nil {
		return nil, ErrConfig
	}
	cfg.IdleTCPClosed = min(cfg.IdleTCPClosed, cfg.IdleTCP)
	var seed [16]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	f := &Filter{cfg: cfg, now: now, seed: &seeds{binary.LittleEndian.Uint64(seed[:8]), binary.LittleEndian.Uint64(seed[8:])}}
	for i := range f.sh {
		f.sh[i].slots, f.sh[i].spare = make([]flow, per), make([]flow, per)
	}
	f.frags.slots, f.frags.spare = make([]fragment, cfg.Fragments), make([]fragment, cfg.Fragments)
	return f, nil
}

const (
	k1 = 0xa0761d6478bd642f
	k2 = 0xe7037ed1a0b428db
	k3 = 0x8ebc6af09c88c6e3
	k4 = 0x589965cc75374cc3
)

func mum(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	return hi ^ lo
}

type seeds [2]uint64

func pair(s *seeds, a, b *[16]byte, x uint64) uint64 {
	l0, l1 := binary.LittleEndian.Uint64(a[:8]), binary.LittleEndian.Uint64(a[8:])
	r0, r1 := binary.LittleEndian.Uint64(b[:8]), binary.LittleEndian.Uint64(b[8:])
	return mum(mum(l0^s[0], l1^s[1]^k1)^mum(r0^s[1]^k2, r1^s[0]), x^k3^s[0]) ^ k4
}

func hash(s *seeds, k *key) uint64 {
	h := pair(s, &k.local, &k.remote, uint64(k.proto)|uint64(k.lport)<<8|uint64(k.rport)<<24)
	return h ^ h>>29
}

func (f *Filter) shard(h uint64) *shard { return &f.sh[h>>60] }

func (s *shard) find(k *key, h uint64) int {
	mask := uint64(len(s.slots) - 1)
	for i := h & mask; ; i = (i + 1) & mask {
		fl := &s.slots[i]
		if !fl.used {
			return -1
		}
		if fl.key == *k {
			return int(i)
		}
	}
}

func (s *shard) put(slots []flow, fl flow, h uint64) {
	mask := uint64(len(slots) - 1)
	i := h & mask
	for slots[i].used {
		i = (i + 1) & mask
	}
	slots[i] = fl
}

func (s *shard) insert(fl flow, h uint64) bool {
	if 4*(s.n+1) > 3*len(s.slots) {
		return false
	}
	s.put(s.slots, fl, h)
	s.n++
	return true
}

func (s *shard) keep(seed *seeds, ok func(*flow) bool) {
	clear(s.spare)
	n := 0
	for i := range s.slots {
		fl := &s.slots[i]
		if fl.used && ok(fl) {
			s.put(s.spare, *fl, hash(seed, &fl.key))
			n++
		}
	}
	s.slots, s.spare, s.n = s.spare, s.slots, n
}

func self(v *View, a *[16]byte) bool {
	for i := range v.Addrs {
		if v.Addrs[i] == *a {
			return true
		}
	}
	return false
}

func port(proto uint8, p uint16) uint16 {
	if proto != protoTCP && proto != protoUDP {
		return 0
	}
	return p
}

func family(a *[16]byte) ([16]byte, uint8) {
	if !v4mapped(a) {
		return *a, 16
	}
	var b [16]byte
	copy(b[:4], a[12:])
	return b, 4
}

func forwardable(v *View, a *[16]byte) bool {
	fw := v.Forward
	if fw == nil || self(v, a) {
		return false
	}
	if _, blocked := fw.blocked.Lookup(a); blocked {
		return false
	}
	if c, connected := fw.connected.Lookup(a); connected {
		r, routed := fw.routes.Lookup(a)
		return routed && r >= c
	}
	return true
}

func via(v *View, node state.FID, slot int, k *key, a *[16]byte) bool {
	var size uint8
	*a, size = family(&k.local)
	return slot < v.Peers.Nodes() && forwardable(v, &k.local) && v.Policy.PermittedVia(node, v.Self, a, size, k.proto, port(k.proto, k.lport))
}

func (f *Filter) Received(b []byte) bool {
	var p packet
	v := f.view.Load()
	if v == nil || !parse(b, &p) {
		return false
	}
	switch {
	case p.frag == later:
		return f.later(v, &p, false)
	case p.err:
		k := key{local: p.in.src, remote: p.in.dst, proto: p.in.proto, lport: p.in.sport, rport: p.in.dport}
		return f.reported(v, &p, &k, &p.src)
	}
	k := key{local: p.dst, remote: p.src, proto: p.proto, lport: p.dport, rport: p.sport}
	h := hash(f.seed, &k)
	s := f.shard(h)
	s.mu.Lock()
	slot, ok := f.inbound(v, s, &p, &k, h)
	s.mu.Unlock()
	if ok && p.frag == first {
		f.frags.record(f, v, &p, false, slot)
	}
	return ok
}

func (f *Filter) inbound(v *View, s *shard, p *packet, k *key, h uint64) (int, bool) {
	own := self(v, &p.dst)
	if f.view.Load() != v || !own && (v.Forward == nil || p.options) {
		return 0, false
	}
	if i := s.find(k, h); i >= 0 {
		fl := &s.slots[i]
		if !echoDirection(p, fl.out, false) {
			return 0, false
		}
		if p.flags != 0 {
			fl.track(p.flags, false)
		}
		fl.last = f.now()
		return int(fl.slot), true
	}
	s.addr = p.src
	node, slot, routed, ok := resolve(v, &s.addr)
	if !ok {
		return 0, false
	}
	if p.reply || routed {
		return 0, false
	}
	fl := flow{key: *k, node: node, slot: int32(slot), used: true, tcp: marks(p.flags, false), last: f.now()}
	if own {
		if !v.Policy.Permitted(node, v.Self, p.proto, port(p.proto, p.dport)) {
			return 0, false
		}
	} else {
		if !via(v, node, slot, k, &s.fam) {
			return 0, false
		}
		fl.fwd = true
	}
	return slot, f.open(s, fl, h)
}

func resolve(v *View, a *[16]byte) (state.FID, int, bool, bool) {
	if node, slot, ok := v.Peers.Peer(a); ok {
		return node, slot, false, true
	}
	node, slot, ok := v.Peers.Via(a)
	return node, slot, ok, ok
}

func (f *Filter) Outbound(b []byte) bool {
	var p packet
	v := f.view.Load()
	if v == nil || !parse(b, &p) {
		return false
	}
	switch {
	case p.frag == later:
		return f.later(v, &p, true)
	case p.err:
		k := key{local: p.in.dst, remote: p.in.src, proto: p.in.proto, lport: p.in.dport, rport: p.in.sport}
		return f.reported(v, &p, &k, &p.dst)
	}
	k := key{local: p.src, remote: p.dst, proto: p.proto, lport: p.sport, rport: p.dport}
	h := hash(f.seed, &k)
	s := f.shard(h)
	s.mu.Lock()
	slot, ok := f.outbound(v, s, &p, &k, h)
	s.mu.Unlock()
	if ok && p.frag == first {
		f.frags.record(f, v, &p, true, slot)
	}
	return ok
}

func (f *Filter) outbound(v *View, s *shard, p *packet, k *key, h uint64) (int, bool) {
	own := self(v, &p.src)
	if f.view.Load() != v || !own && p.options {
		return 0, false
	}
	if i := s.find(k, h); i >= 0 {
		fl := &s.slots[i]
		if !echoDirection(p, fl.out, true) {
			return 0, false
		}
		if p.flags != 0 {
			fl.track(p.flags, true)
		}
		fl.last = f.now()
		return int(fl.slot), true
	}
	s.addr = p.dst
	node, slot, routed, ok := resolve(v, &s.addr)
	if !ok {
		return 0, false
	}
	if !own || p.reply || !permitted(v, node, routed, &k.remote, &s.fam, p.proto, port(p.proto, p.dport)) {
		return 0, false
	}
	return slot, f.open(s, flow{key: *k, node: node, slot: int32(slot), out: true, routed: routed, used: true, tcp: marks(p.flags, true), last: f.now()}, h)
}

func permitted(v *View, node state.FID, routed bool, remote, scratch *[16]byte, proto uint8, port uint16) bool {
	if !routed {
		return v.Policy.Permitted(v.Self, node, proto, port)
	}
	var size uint8
	*scratch, size = family(remote)
	return v.Policy.PermittedVia(v.Self, node, scratch, size, proto, port)
}

func (f *Filter) reported(v *View, p *packet, k *key, peerAddr *[16]byte) bool {
	if p.dst != p.in.src {
		return false
	}
	h := hash(f.seed, k)
	s := f.shard(h)
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.view.Load() != v {
		return false
	}
	i := s.find(k, h)
	if i < 0 {
		return false
	}
	fl := &s.slots[i]
	s.addr = *peerAddr
	if node, slot, ok := v.Peers.Peer(&s.addr); ok && node == fl.node && slot == int(fl.slot) {
		return true
	}
	if !fl.routed {
		return false
	}
	node, slot, ok := v.Peers.Via(&s.addr)
	return ok && node == fl.node && slot == int(fl.slot)
}

func echoDirection(p *packet, out, sending bool) bool {
	if !p.request && !p.reply {
		return true
	}
	return p.request == (out == sending)
}

func (f *Filter) open(s *shard, fl flow, h uint64) bool {
	c := &f.counts[fl.slot]
	if c.Add(1) > int32(f.cfg.PerPeer) || !s.insert(fl, h) {
		c.Add(-1)
		return false
	}
	return true
}

func flowPort(fl *flow, remote bool) uint16 {
	if remote {
		return port(fl.key.proto, fl.key.rport)
	}
	return port(fl.key.proto, fl.key.lport)
}

func (f *Filter) Swap(v *View) {
	for i := range f.sh {
		f.sh[i].mu.Lock()
	}
	f.frags.mu.Lock()
	f.frags.reset(v)
	f.view.Store(v)
	var counts []atomic.Int32
	if v != nil {
		counts = make([]atomic.Int32, v.Peers.Count())
	}
	var scratch [16]byte
	valid := func(fl *flow) bool {
		if v == nil {
			return false
		}
		node, slot, ok := v.Peers.Peer(&fl.key.remote)
		if fl.routed {
			node, slot, ok = v.Peers.Via(&fl.key.remote)
		}
		if !ok || node != fl.node {
			return false
		}
		switch {
		case fl.fwd:
			ok = via(v, node, slot, &fl.key, &scratch)
		case !self(v, &fl.key.local):
			ok = false
		case fl.out:
			ok = permitted(v, node, fl.routed, &fl.key.remote, &scratch, fl.key.proto, flowPort(fl, true))
		default:
			ok = v.Policy.Permitted(node, v.Self, fl.key.proto, flowPort(fl, false))
		}
		if !ok {
			return false
		}
		fl.slot = int32(slot)
		counts[slot].Add(1)
		return true
	}
	for i := range f.sh {
		f.sh[i].keep(f.seed, valid)
	}
	f.counts = counts
	f.frags.mu.Unlock()
	for i := range f.sh {
		f.sh[i].mu.Unlock()
	}
}

func (f *Filter) idle(fl *flow) int64 {
	switch fl.key.proto {
	case protoTCP:
		if fl.closed() {
			return int64(f.cfg.IdleTCPClosed)
		}
		return int64(f.cfg.IdleTCP)
	case protoUDP:
		return int64(f.cfg.IdleUDP)
	}
	return int64(f.cfg.IdleICMP)
}

func (f *Filter) Sweep() {
	now := f.now()
	for i := range f.sh {
		s := &f.sh[i]
		s.mu.Lock()
		s.keep(f.seed, func(fl *flow) bool {
			if now-fl.last < f.idle(fl) {
				return true
			}
			f.counts[fl.slot].Add(-1)
			return false
		})
		s.mu.Unlock()
	}
	f.frags.sweep(f, now)
}

func (f *Filter) Config() Config { return f.cfg }

func (f *Filter) Len() int {
	n := 0
	for i := range f.sh {
		s := &f.sh[i]
		s.mu.Lock()
		n += s.n
		s.mu.Unlock()
	}
	return n
}
