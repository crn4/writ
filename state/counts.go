package state

type Usage struct {
	Nodes   uint32
	Devices uint32
	Facts   uint32
}

func (s *State) countFact(f FID, delta int32) {
	fact := &s.facts[f]
	b := uint32(fact.Basis)
	s.add(slotEraFacts, b, delta)
	switch fact.Kind {
	case FactNode:
		s.add(slotEraNodes, b, delta)
		if s.nodes[fact.Ext].Personal {
			s.add(slotEraDevices, b, delta)
		}
	case FactPool:
		s.setSlot(slotEraNodes, b, s.slot(slotEraNodes, b)+uint32(delta)*s.pools[fact.Ext].MemberLimit)
	}
}

func (s *State) retireNodeFacts(node FID, t uint64) {
	for f := FID(s.slot(slotNodeFactHead, uint32(node))); f != NoFact; f = FID(s.slot(slotFactNextOnNode, uint32(f))) {
		if s.facts[f].GoneAt == 0 {
			s.countFact(f, -1)
			s.editFact(f).GoneAt = t
		}
	}
}

func (s *State) own(e EID) Usage {
	return Usage{
		Nodes:   s.slot(slotEraNodes, uint32(e)),
		Devices: s.slot(slotEraDevices, uint32(e)),
		Facts:   s.slot(slotEraFacts, uint32(e)),
	}
}

func (s *State) Usage(e EID, t uint64) Usage {
	u := s.own(e)
	for c := EID(s.slot(slotEraChildHead, uint32(e))); c != NoEra; c = EID(s.slot(slotEraNextSibling, uint32(c))) {
		if !s.Alive(c, t) {
			continue
		}
		cu := s.own(c)
		u.Nodes += cu.Nodes
		u.Facts += cu.Facts + 1
	}
	return u
}

func (s *State) unlink(head, next slot, list, item uint32) {
	prev := uint32(NoFact)
	for i := s.slot(head, list); i != item; i = s.slot(next, i) {
		prev = i
	}
	if prev == uint32(NoFact) {
		s.setSlot(head, list, s.slot(next, item))
	} else {
		s.setSlot(next, prev, s.slot(next, item))
	}
}
