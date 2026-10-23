package state

import (
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
)

type labelKey [codec.MaxLabelSize + 1]byte

type labels struct {
	ids   map[labelKey]uint32
	spans []span
	arena []byte
}

func keyOf(b []byte) labelKey {
	var k labelKey
	k[0] = byte(len(b))
	copy(k[1:], b)
	return k
}

func (s *State) labelID(b []byte) uint32 {
	k := keyOf(b)
	if id, ok := s.labels.ids[k]; ok {
		return id
	}
	id := uint32(len(s.labels.spans))
	s.labels.spans = append(s.labels.spans, span{off: uint32(len(s.labels.arena)), n: uint32(len(b))})
	s.labels.arena = append(s.labels.arena, b...)
	s.labels.ids[k] = id
	s.j.maps = append(s.j.maps, mapUndo{m: mapLabels, k: uint64(id)})
	return id
}

func (s *State) findLabel(b []byte) (uint32, bool) {
	id, ok := s.labels.ids[keyOf(b)]
	return id, ok
}

func (l *labels) forget(id uint32) {
	sp := l.spans[id]
	delete(l.ids, keyOf(l.arena[sp.off:sp.off+sp.n]))
	l.spans = l.spans[:id]
}

const trieRoot uint32 = 0

type trie struct {
	children map[uint64]uint32
	parent   []uint32
	depth    []uint8
}

func (t *trie) truncate(n int) {
	t.parent, t.depth = t.parent[:n], t.depth[:n]
}

func childKey(parent, label uint32) uint64 {
	return uint64(parent)<<32 | uint64(label)
}

func (s *State) pathNode(p op.Path) uint32 {
	n := trieRoot
	for c := p.Labels(); ; {
		l, ok := c.Next()
		if !ok {
			return n
		}
		lid := s.labelID(l)
		k := childKey(n, lid)
		next, ok := s.trie.children[k]
		if !ok {
			next = uint32(len(s.trie.parent))
			s.trie.parent = append(s.trie.parent, n)
			s.trie.depth = append(s.trie.depth, s.trie.depth[n]+1)
			s.trie.children[k] = next
			s.j.maps = append(s.j.maps, mapUndo{m: mapTrie, k: k})
		}
		n = next
	}
}

func (s *State) findPath(p op.Path) (uint32, bool) {
	n := trieRoot
	for c := p.Labels(); ; {
		l, ok := c.Next()
		if !ok {
			return n, true
		}
		lid, ok := s.findLabel(l)
		if !ok {
			return 0, false
		}
		if n, ok = s.trie.children[childKey(n, lid)]; !ok {
			return 0, false
		}
	}
}
