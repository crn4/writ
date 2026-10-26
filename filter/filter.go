package filter

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/state"
)

var ErrConfig = errors.New("filter: invalid config")

const shardCount = 16

type Policy interface {
	Permitted(src, dst state.FID, proto uint8, port uint16) bool
}

type Peers interface {
	Peer(addr *[16]byte) (node state.FID, slot int, ok bool)
	Count() int
}

type View struct {
	Policy Policy
	Peers  Peers
	Self   state.FID
	Addrs  [][16]byte
}

type Config struct {
	Capacity int
	PerPeer  int
	IdleTCP  time.Duration
	IdleUDP  time.Duration
	IdleICMP time.Duration
}

type key struct {
	remote [16]byte
	proto  uint8
	local  uint16
	rport  uint16
}

type flow struct {
	key  key
	node state.FID
	slot int32
	out  bool
	used bool
	last int64
}

type shard struct {
	mu    sync.Mutex
	slots []flow
	spare []flow
	n     int
	addr  [16]byte
}

type Filter struct {
	cfg    Config
	view   atomic.Pointer[View]
	sh     [shardCount]shard
	now    func() int64
	seed   uint64
	counts []atomic.Int32
}

func New(cfg Config, now func() int64) (*Filter, error) {
	per := cfg.Capacity / shardCount
	if per < 4 || per&(per-1) != 0 || cfg.PerPeer < 1 || cfg.PerPeer > cfg.Capacity || cfg.IdleTCP <= 0 || cfg.IdleUDP <= 0 ||
		cfg.IdleICMP <= 0 || now == nil {
		return nil, ErrConfig
	}
	var seed [8]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	f := &Filter{cfg: cfg, now: now, seed: binary.LittleEndian.Uint64(seed[:])}
	for i := range f.sh {
		f.sh[i].slots, f.sh[i].spare = make([]flow, per), make([]flow, per)
	}
	return f, nil
}

func hash(seed uint64, k *key) uint64 {
	h := uint64(14695981039346656037) ^ seed
	for _, b := range k.remote {
		h = (h ^ uint64(b)) * 1099511628211
	}
	h = (h ^ uint64(k.proto)) * 1099511628211
	h = (h ^ uint64(k.local)) * 1099511628211
	h = (h ^ uint64(k.rport)) * 1099511628211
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

func (s *shard) keep(seed uint64, ok func(*flow) bool) {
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

func port(p *packet) uint16 {
	if p.proto != protoTCP && p.proto != protoUDP {
		return 0
	}
	return p.dport
}

func (f *Filter) Inbound(b []byte, peer state.FID) bool {
	return f.receive(b, peer, true)
}

func (f *Filter) Received(b []byte) bool {
	return f.receive(b, 0, false)
}

func (f *Filter) receive(b []byte, peer state.FID, check bool) bool {
	var p packet
	if !parse(b, &p) {
		return false
	}
	k := key{remote: p.src, proto: p.proto, local: p.dport, rport: p.sport}
	h := hash(f.seed, &k)
	s := f.shard(h)
	s.mu.Lock()
	ok := f.inbound(s, &p, &k, h, peer, check)
	s.mu.Unlock()
	return ok
}

func (f *Filter) inbound(s *shard, p *packet, k *key, h uint64, peer state.FID, check bool) bool {
	v := f.view.Load()
	if v == nil || !self(v, &p.dst) {
		return false
	}
	s.addr = p.src
	node, slot, ok := v.Peers.Peer(&s.addr)
	if !ok || check && node != peer {
		return false
	}
	if i := s.find(k, h); i >= 0 {
		fl := &s.slots[i]
		if fl.node != node || !echoDirection(p, fl.out, false) {
			return false
		}
		fl.last = f.now()
		return true
	}
	if p.reply || !v.Policy.Permitted(node, v.Self, p.proto, port(p)) {
		return false
	}
	return f.open(s, flow{key: *k, node: node, slot: int32(slot), used: true, last: f.now()}, h)
}

func (f *Filter) Outbound(b []byte) bool {
	var p packet
	if !parse(b, &p) {
		return false
	}
	k := key{remote: p.dst, proto: p.proto, local: p.sport, rport: p.dport}
	h := hash(f.seed, &k)
	s := f.shard(h)
	s.mu.Lock()
	ok := f.outbound(s, &p, &k, h)
	s.mu.Unlock()
	return ok
}

func (f *Filter) outbound(s *shard, p *packet, k *key, h uint64) bool {
	v := f.view.Load()
	if v == nil || !self(v, &p.src) {
		return false
	}
	s.addr = p.dst
	node, slot, ok := v.Peers.Peer(&s.addr)
	if !ok {
		return false
	}
	if i := s.find(k, h); i >= 0 {
		fl := &s.slots[i]
		if fl.node != node || !echoDirection(p, fl.out, true) {
			return false
		}
		fl.last = f.now()
		return true
	}
	if p.reply || !v.Policy.Permitted(v.Self, node, p.proto, port(p)) {
		return false
	}
	return f.open(s, flow{key: *k, node: node, slot: int32(slot), out: true, used: true, last: f.now()}, h)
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
	if fl.key.proto != protoTCP && fl.key.proto != protoUDP {
		return 0
	}
	if remote {
		return fl.key.rport
	}
	return fl.key.local
}

func (f *Filter) Swap(v *View) {
	for i := range f.sh {
		f.sh[i].mu.Lock()
	}
	f.view.Store(v)
	var counts []atomic.Int32
	if v != nil {
		counts = make([]atomic.Int32, v.Peers.Count())
	}
	valid := func(fl *flow) bool {
		if v == nil {
			return false
		}
		node, slot, ok := v.Peers.Peer(&fl.key.remote)
		if !ok || node != fl.node {
			return false
		}
		if fl.out && !v.Policy.Permitted(v.Self, node, fl.key.proto, flowPort(fl, true)) ||
			!fl.out && !v.Policy.Permitted(node, v.Self, fl.key.proto, flowPort(fl, false)) {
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
	for i := range f.sh {
		f.sh[i].mu.Unlock()
	}
}

func (f *Filter) idle(proto uint8) int64 {
	switch proto {
	case protoTCP:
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
			if now-fl.last < f.idle(fl.key.proto) {
				return true
			}
			f.counts[fl.slot].Add(-1)
			return false
		})
		s.mu.Unlock()
	}
}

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
