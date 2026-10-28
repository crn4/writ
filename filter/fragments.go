package filter

import (
	"sync"

	"github.com/crn4/writ/state"
)

type fragKey struct {
	src, dst [16]byte
	proto    uint8
	out      bool
	id       uint32
}

type fragment struct {
	key    fragKey
	node   state.FID
	slot   int32
	routed bool
	used   bool
	until  int64
}

type fragments struct {
	mu     sync.Mutex
	slots  []fragment
	spare  []fragment
	n      int
	counts []int32
	addr   [16]byte
}

func fragHash(seed *seeds, k *fragKey) uint64 {
	x := uint64(k.proto) | uint64(k.id)<<8
	if k.out {
		x |= 1 << 40
	}
	h := pair(seed, &k.src, &k.dst, x)
	return h ^ h>>29
}

func (t *fragments) find(slots []fragment, k *fragKey, h uint64) (int, bool) {
	mask := uint64(len(slots) - 1)
	for i := h & mask; ; i = (i + 1) & mask {
		if !slots[i].used {
			return int(i), false
		}
		if slots[i].key == *k {
			return int(i), true
		}
	}
}

func (t *fragments) record(f *Filter, v *View, p *packet, out bool, node state.FID, slot int, routed bool) {
	k := fragKey{src: p.src, dst: p.dst, proto: p.proto, out: out, id: p.id}
	h := fragHash(f.seed, &k)
	now := f.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	i, found := t.find(t.slots, &k, h)
	if found || f.view.Load() != v {
		return
	}
	if slot >= len(t.counts) || t.counts[slot] >= int32(f.cfg.FragPeer) || 4*(t.n+1) > 3*len(t.slots) {
		return
	}
	t.slots[i] = fragment{key: k, node: node, slot: int32(slot), routed: routed, used: true, until: now + int64(f.cfg.FragIdle)}
	t.n++
	t.counts[slot]++
}

func (f *Filter) later(v *View, p *packet, out bool, peer state.FID, check bool) bool {
	t := &f.frags
	k := fragKey{src: p.src, dst: p.dst, proto: p.proto, out: out, id: p.id}
	h := fragHash(f.seed, &k)
	now := f.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if f.view.Load() != v || p.options && !self(v, &p.dst) && !self(v, &p.src) {
		return false
	}
	i, found := t.find(t.slots, &k, h)
	if !found || t.slots[i].until <= now {
		return false
	}
	t.addr = p.src
	if out {
		t.addr = p.dst
	}
	node, _, ok := v.Peers.Peer(&t.addr)
	if t.slots[i].routed {
		node, _, ok = v.Peers.Via(&t.addr)
	}
	if !ok || node != t.slots[i].node || check && node != peer {
		return false
	}
	return true
}

func (t *fragments) reset(v *View) {
	clear(t.slots)
	t.n = 0
	t.counts = nil
	if v != nil {
		t.counts = make([]int32, v.Peers.Count())
	}
}

func (t *fragments) sweep(f *Filter, now int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	clear(t.spare)
	clear(t.counts)
	n := 0
	for i := range t.slots {
		fr := &t.slots[i]
		if !fr.used || fr.until <= now {
			continue
		}
		j, _ := t.find(t.spare, &fr.key, fragHash(f.seed, &fr.key))
		t.spare[j] = *fr
		t.counts[fr.slot]++
		n++
	}
	t.slots, t.spare, t.n = t.spare, t.slots, n
}
