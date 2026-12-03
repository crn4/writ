package state

import (
	"github.com/crn4/writ/merkle"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

type Anchor struct {
	Validator op.ValidatorKey
	Freshness KID
	Endpoint  op.Endpoint
	Since     uint64
}

type Control struct {
	ChainID     []byte
	AppVersion  uint64
	Next        uint64
	At          uint64
	Regenesis   uint64
	Params      params.Params
	RootKeys    []KID
	Threshold   uint8
	RootCounter uint64
	Anchors     []Anchor
}

type refEntry struct {
	first uint32
	n     uint32
}

type dirty struct {
	keys, eras, facts []uint32
	control           bool
}

type State struct {
	control  Control
	keys     []Key
	eras     []Era
	facts    []Fact
	nodes    []Node
	attached []Attached
	allows   []Allow
	pools    []Pool
	arena    []byte

	keyIndex map[op.KeyID]KID
	refs     map[refID]refEntry
	names    map[uint64]FID
	ipv4     map[uint64]FID
	subjects map[uint64]KID
	labels   labels
	trie     trie
	slots    [slotCount][]uint32

	j     journal
	gen   uint64
	dirty dirty
	trees [Sections]merkle.Tree
	enc   []byte
}

type refID uint64

func refKey(author KID, counter uint64) refID {
	return refID(uint64(author)<<32 | counter&0xffffffff)
}

func (c Control) Version(t uint64) uint64 {
	if c.At != 0 && t >= c.At {
		return c.Next
	}
	return c.AppVersion
}

func (c Control) Pending(t uint64) bool {
	return c.At != 0 && t < c.At
}

func (s *State) Version(t uint64) uint64 {
	return s.control.Version(t)
}

func (s *State) Control() Control {
	return s.control
}

func (s *State) KeyCount() int  { return len(s.keys) }
func (s *State) EraCount() int  { return len(s.eras) }
func (s *State) FactCount() int { return len(s.facts) }

func (s *State) Key(k KID) Key                 { return s.keys[k] }
func (s *State) Era(e EID) Era                 { return s.eras[e] }
func (s *State) Fact(f FID) Fact               { return s.facts[f] }
func (s *State) Node(f FID) Node               { return s.nodes[s.facts[f].Ext] }
func (s *State) Attached(f FID) Attached       { return s.attached[s.facts[f].Ext] }
func (s *State) Allow(f FID) Allow             { return s.allows[s.facts[f].Ext] }
func (s *State) Pool(f FID) Pool               { return s.pools[s.facts[f].Ext] }
func (s *State) Bytes(sp span) []byte          { return s.arena[sp.off : sp.off+sp.n : sp.off+sp.n] }
func (s *State) slot(sl slot, i uint32) uint32 { return s.slots[sl][i] }

func (s *State) KeyByID(id op.KeyID) (KID, bool) {
	k, ok := s.keyIndex[id]
	return k, ok
}

func (s *State) author(id op.KeyID) (KID, bool) {
	if id.IsRoot() {
		return NoKey, true
	}
	return s.KeyByID(id)
}

func (s *State) EraByRef(r op.EraRef) (EID, bool) {
	a, ok := s.author(r.Author)
	if !ok {
		return NoEra, false
	}
	e, ok := s.refs[refKey(a, r.Counter)]
	if !ok || e.first&eraBit == 0 {
		return NoEra, false
	}
	return EID(e.first &^ eraBit), true
}

func (s *State) FactByRef(r op.FactRef) (FID, bool) {
	a, ok := s.author(r.Author)
	if !ok {
		return NoFact, false
	}
	e, ok := s.refs[refKey(a, r.Counter)]
	if !ok || e.first&eraBit != 0 || r.Index >= e.n {
		return NoFact, false
	}
	return FID(e.first + r.Index), true
}

const eraBit = 1 << 31

func (s *State) store(b []byte) span {
	sp := span{off: uint32(len(s.arena)), n: uint32(len(b))}
	s.arena = append(s.arena, b...)
	return sp
}

func (s *State) mapSet(m mapKind, k uint64, v uint32) {
	var old uint32
	var had bool
	switch m {
	case mapNames:
		var o FID
		o, had = s.names[k]
		old = uint32(o)
		s.names[k] = FID(v)
	case mapIPv4:
		var o FID
		o, had = s.ipv4[k]
		old = uint32(o)
		s.ipv4[k] = FID(v)
	case mapSubjectLabels:
		var o KID
		o, had = s.subjects[k]
		old = uint32(o)
		s.subjects[k] = KID(v)
	}
	s.j.maps = append(s.j.maps, mapUndo{m: m, k: k, old: old, had: had})
}

func (s *State) restoreMap(u mapUndo) {
	switch u.m {
	case mapNames:
		restore(s.names, u.k, FID(u.old), u.had)
	case mapIPv4:
		restore(s.ipv4, u.k, FID(u.old), u.had)
	case mapSubjectLabels:
		restore(s.subjects, u.k, KID(u.old), u.had)
	case mapTrie:
		delete(s.trie.children, u.k)
	case mapLabels:
		s.labels.forget(uint32(u.k))
	}
}

func restore[V any](m map[uint64]V, k uint64, old V, had bool) {
	if had {
		m[k] = old
	} else {
		delete(m, k)
	}
}

func (s *State) ChainID() []byte {
	return s.control.ChainID
}

func (s *State) Params() params.Params {
	return s.control.Params
}

func (s *State) Root() ([]KID, uint8) {
	return s.control.RootKeys, s.control.Threshold
}
