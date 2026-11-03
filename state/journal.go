package state

type slot uint8

const (
	slotEraNodes slot = iota
	slotEraDevices
	slotEraFacts
	slotEraChildHead
	slotEraNextSibling
	slotEraNextOfSubject
	slotSubjectEraHead
	slotSubjectCurrent
	slotNodeFactHead
	slotFactNextOnNode
	slotEraInviteHead
	slotFactNextInvite
	slotFactNextLifetime
	slotGlobal
	slotFactUncounted
	slotCount
)

type mapKind uint8

const (
	mapTrie mapKind = iota
	mapNames
	mapIPv4
	mapSubjectLabels
	mapLabels
)

type rewrite[T any] struct {
	id  uint32
	old T
}

type slotUndo struct {
	s   slot
	i   uint32
	old uint32
}

type mapUndo struct {
	m   mapKind
	k   uint64
	old uint32
	had bool
}

type Mark struct {
	gen                              uint64
	keys, eras, facts                int
	nodes, attached, allows, invites int
	pools                            int
	arena, labelArena, trie          int
	keyUndo, eraUndo, factUndo       int
	inviteUndo                       int
	controlUndo, slotUndo, mapUndo   int
	refUndo                          int
	dirtyKeys, dirtyEras, dirtyFacts int
	dirtyControl                     bool
}

type journal struct {
	keys    []rewrite[Key]
	eras    []rewrite[Era]
	facts   []rewrite[Fact]
	invites []rewrite[Invite]
	control []Control
	slots   []slotUndo
	maps    []mapUndo
	refs    []refID
}

func (s *State) Mark() Mark {
	return Mark{
		gen:  s.gen,
		keys: len(s.keys), eras: len(s.eras), facts: len(s.facts),
		nodes: len(s.nodes), attached: len(s.attached), allows: len(s.allows), invites: len(s.invites), pools: len(s.pools),
		arena: len(s.arena), labelArena: len(s.labels.arena), trie: len(s.trie.parent),
		keyUndo: len(s.j.keys), eraUndo: len(s.j.eras), factUndo: len(s.j.facts),
		inviteUndo:  len(s.j.invites),
		controlUndo: len(s.j.control), slotUndo: len(s.j.slots), mapUndo: len(s.j.maps), refUndo: len(s.j.refs),
		dirtyKeys: len(s.dirty.keys), dirtyEras: len(s.dirty.eras), dirtyFacts: len(s.dirty.facts),
		dirtyControl: s.dirty.control,
	}
}

func (s *State) Rollback(m Mark) {
	if !s.reaches(m) {
		panic("state: rollback to a mark of another journal")
	}
	for _, k := range s.keys[m.keys:] {
		delete(s.keyIndex, k.ID)
	}
	for _, r := range s.j.refs[m.refUndo:] {
		delete(s.refs, r)
	}
	s.j.refs = s.j.refs[:m.refUndo]
	for i := len(s.j.maps) - 1; i >= m.mapUndo; i-- {
		u := s.j.maps[i]
		s.restoreMap(u)
	}
	for i := len(s.j.slots) - 1; i >= m.slotUndo; i-- {
		u := s.j.slots[i]
		s.slots[u.s][u.i] = u.old
	}
	undo(s.keys, s.j.keys[m.keyUndo:])
	undo(s.eras, s.j.eras[m.eraUndo:])
	undo(s.facts, s.j.facts[m.factUndo:])
	undo(s.invites, s.j.invites[m.inviteUndo:])
	if len(s.j.control) > m.controlUndo {
		s.control = s.j.control[m.controlUndo]
	}
	s.keys, s.eras, s.facts = s.keys[:m.keys], s.eras[:m.eras], s.facts[:m.facts]
	s.nodes, s.attached, s.allows, s.invites = s.nodes[:m.nodes], s.attached[:m.attached], s.allows[:m.allows], s.invites[:m.invites]
	s.pools = s.pools[:m.pools]
	s.arena, s.labels.arena = s.arena[:m.arena], s.labels.arena[:m.labelArena]
	s.trie.truncate(m.trie)
	for i := range s.slots {
		s.slots[i] = s.slots[i][:s.slotLen(slot(i), m)]
	}
	s.j.keys, s.j.eras, s.j.facts = s.j.keys[:m.keyUndo], s.j.eras[:m.eraUndo], s.j.facts[:m.factUndo]
	s.j.invites = s.j.invites[:m.inviteUndo]
	s.j.control, s.j.slots, s.j.maps = s.j.control[:m.controlUndo], s.j.slots[:m.slotUndo], s.j.maps[:m.mapUndo]
	s.dirty.keys, s.dirty.eras, s.dirty.facts = s.dirty.keys[:m.dirtyKeys], s.dirty.eras[:m.dirtyEras], s.dirty.facts[:m.dirtyFacts]
	s.dirty.control = m.dirtyControl
}

func (s *State) reaches(m Mark) bool {
	return m.gen == s.gen &&
		m.keys <= len(s.keys) && m.eras <= len(s.eras) && m.facts <= len(s.facts) &&
		m.nodes <= len(s.nodes) && m.attached <= len(s.attached) && m.allows <= len(s.allows) && m.invites <= len(s.invites) && m.pools <= len(s.pools) &&
		m.arena <= len(s.arena) && m.labelArena <= len(s.labels.arena) && m.trie <= len(s.trie.parent) &&
		m.keyUndo <= len(s.j.keys) && m.eraUndo <= len(s.j.eras) && m.factUndo <= len(s.j.facts) && m.inviteUndo <= len(s.j.invites) &&
		m.controlUndo <= len(s.j.control) && m.slotUndo <= len(s.j.slots) && m.mapUndo <= len(s.j.maps) && m.refUndo <= len(s.j.refs) &&
		m.dirtyKeys <= len(s.dirty.keys) && m.dirtyEras <= len(s.dirty.eras) && m.dirtyFacts <= len(s.dirty.facts)
}

func (s *State) Release() {
	s.gen++
	s.j.keys, s.j.eras, s.j.facts = s.j.keys[:0], s.j.eras[:0], s.j.facts[:0]
	s.j.invites = s.j.invites[:0]
	s.j.control, s.j.slots, s.j.maps, s.j.refs = s.j.control[:0], s.j.slots[:0], s.j.maps[:0], s.j.refs[:0]
}

func undo[T any](dst []T, entries []rewrite[T]) {
	for i := len(entries) - 1; i >= 0; i-- {
		dst[entries[i].id] = entries[i].old
	}
}

func (s *State) slotLen(sl slot, m Mark) int {
	switch sl {
	case slotGlobal:
		return globalSlots
	case slotEraNodes, slotEraDevices, slotEraFacts, slotEraChildHead, slotEraNextSibling, slotEraNextOfSubject, slotEraInviteHead:
		return m.eras
	case slotSubjectEraHead, slotSubjectCurrent:
		return m.keys
	}
	return m.facts
}

func (s *State) setSlot(sl slot, i uint32, v uint32) {
	s.j.slots = append(s.j.slots, slotUndo{s: sl, i: i, old: s.slots[sl][i]})
	s.slots[sl][i] = v
}
