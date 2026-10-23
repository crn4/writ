package state

import "math"

const never = math.MaxUint64

func addSat(a, b uint64) uint64 {
	if a > never-b {
		return never
	}
	return a + b
}

func orNever(t uint64) uint64 {
	if t == 0 {
		return never
	}
	return t
}

func (s *State) ownDeath(e EID) uint64 {
	if e == NoEra {
		return never
	}
	era := &s.eras[e]
	return min(orNever(era.ClosedAt), era.Term)
}

func (s *State) Death(e EID) uint64 {
	if e == NoEra {
		return never
	}
	return min(s.ownDeath(e), s.ownDeath(s.eras[e].Issuer))
}

func (s *State) OwnAlive(e EID, t uint64) bool {
	return t < s.ownDeath(e)
}

func (s *State) Alive(e EID, t uint64) bool {
	return t < s.Death(e)
}

func (s *State) window() uint64 {
	return s.control.Params.OrphanWindow
}

func (s *State) EraOrphan(e EID, t uint64) bool {
	return s.OwnAlive(e, t) && !s.Alive(e, t) && t < addSat(s.Death(e), s.window())
}

func (s *State) FactLive(f FID, t uint64) bool {
	return s.facts[f].GoneAt == 0 && s.Alive(s.facts[f].Basis, t)
}

func (s *State) NodeRemoval(f FID) uint64 {
	n := &s.nodes[s.facts[f].Ext]
	r := min(orNever(s.facts[f].GoneAt), orNever(n.LifetimeEnd))
	r = min(r, addSat(s.Death(s.facts[f].Basis), s.window()))
	return r
}

func (s *State) NodeInForce(f FID, t uint64) bool {
	return s.facts[f].Kind == FactNode && s.FactLive(f, t) && t < orNever(s.nodes[s.facts[f].Ext].LifetimeEnd)
}

func (s *State) FactInForce(f FID, t uint64) bool {
	switch s.facts[f].Kind {
	case FactNode:
		return s.NodeInForce(f, t)
	case FactTag, FactRoute:
		return s.FactLive(f, t) && s.NodeInForce(s.attached[s.facts[f].Ext].Node, t)
	}
	return s.FactLive(f, t)
}

func (s *State) FactOrphan(f FID, t uint64) bool {
	fact := &s.facts[f]
	if fact.GoneAt != 0 || fact.Kind == FactInvite || s.Alive(fact.Basis, t) || t >= addSat(s.Death(fact.Basis), s.window()) {
		return false
	}
	switch fact.Kind {
	case FactNode:
		return t < orNever(s.nodes[fact.Ext].LifetimeEnd)
	case FactTag, FactRoute:
		node := s.attached[fact.Ext].Node
		return t < orNever(s.nodes[s.facts[node].Ext].LifetimeEnd)
	}
	return true
}

func (s *State) KeyUsable(k KID, t uint64) bool {
	key := &s.keys[k]
	if key.Dead {
		return false
	}
	return key.Role != RoleNode || t < s.NodeRemoval(FID(key.Owner))
}

func (s *State) nameTaken(holder FID, t uint64) bool {
	r := s.NodeRemoval(holder)
	return t < addSat(r, s.control.Params.Quarantine)
}

func (s *State) labelTaken(subject KID, t uint64) bool {
	r := s.keys[subject].RevokedAt
	return r == 0 || t < addSat(r, s.control.Params.Quarantine)
}
