package state

func (s *State) addKey(k Key) KID {
	id := KID(len(s.keys))
	s.keys = append(s.keys, k)
	s.keyIndex[k.ID] = id
	s.dirty.keys = append(s.dirty.keys, uint32(id))
	s.slots[slotSubjectEraHead] = append(s.slots[slotSubjectEraHead], uint32(NoEra))
	return id
}

func (s *State) editKey(k KID) *Key {
	s.j.keys = append(s.j.keys, rewrite[Key]{id: uint32(k), old: s.keys[k]})
	s.dirty.keys = append(s.dirty.keys, uint32(k))
	return &s.keys[k]
}

func (s *State) addEra(e Era) EID {
	id := EID(len(s.eras))
	s.eras = append(s.eras, e)
	s.dirty.eras = append(s.dirty.eras, uint32(id))
	s.eraSlots()
	return id
}

func (s *State) eraSlots() {
	for _, sl := range [...]slot{slotEraNodes, slotEraDevices, slotEraFacts} {
		s.slots[sl] = append(s.slots[sl], 0)
	}
	for _, sl := range [...]slot{slotEraChildHead, slotEraNextSibling, slotEraNextOfSubject} {
		s.slots[sl] = append(s.slots[sl], uint32(NoEra))
	}
}

func (s *State) editEra(e EID) *Era {
	s.j.eras = append(s.j.eras, rewrite[Era]{id: uint32(e), old: s.eras[e]})
	s.dirty.eras = append(s.dirty.eras, uint32(e))
	return &s.eras[e]
}

func (s *State) addFact(f Fact) FID {
	id := FID(len(s.facts))
	s.facts = append(s.facts, f)
	s.dirty.facts = append(s.dirty.facts, uint32(id))
	for _, sl := range [...]slot{slotNodeFactHead, slotFactNextOnNode} {
		s.slots[sl] = append(s.slots[sl], uint32(NoFact))
	}
	return id
}

func (s *State) addNode(f Fact, n Node) FID {
	f.Kind, f.Ext = FactNode, uint32(len(s.nodes))
	s.nodes = append(s.nodes, n)
	return s.addFact(f)
}

func (s *State) addAttached(f Fact, a Attached) FID {
	f.Ext = uint32(len(s.attached))
	s.attached = append(s.attached, a)
	return s.addFact(f)
}

func (s *State) addAllow(f Fact, a Allow) FID {
	f.Kind, f.Ext = FactAllow, uint32(len(s.allows))
	s.allows = append(s.allows, a)
	return s.addFact(f)
}

func (s *State) addPool(f Fact, p Pool) FID {
	f.Kind, f.Ext = FactPool, uint32(len(s.pools))
	s.pools = append(s.pools, p)
	return s.addFact(f)
}

func (s *State) editFact(f FID) *Fact {
	s.j.facts = append(s.j.facts, rewrite[Fact]{id: uint32(f), old: s.facts[f]})
	s.dirty.facts = append(s.dirty.facts, uint32(f))
	return &s.facts[f]
}

func (s *State) editControl() *Control {
	s.j.control = append(s.j.control, s.control)
	s.dirty.control = true
	return &s.control
}

func (s *State) addRef(author KID, counter uint64, first uint32, n uint32) {
	k := refKey(author, counter)
	s.refs[k] = refEntry{first: first, n: n}
	s.j.refs = append(s.j.refs, k)
}

func (s *State) push(head slot, next slot, list uint32, item uint32) {
	s.setSlot(next, item, s.slots[head][list])
	s.setSlot(head, list, item)
}

func (s *State) add(sl slot, i uint32, delta int32) {
	s.setSlot(sl, i, uint32(int32(s.slots[sl][i])+delta))
}
