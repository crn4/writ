package state

import (
	"cmp"
	"errors"
	"slices"

	"github.com/crn4/writ/op"
)

var ErrDerived = errors.New("state: derived state differs from a rebuild")

func (s *State) Rebuilt() *State {
	r := empty()
	r.control = s.control
	r.keys, r.eras, r.facts = slices.Clone(s.keys), slices.Clone(s.eras), slices.Clone(s.facts)
	r.nodes, r.attached, r.allows, r.invites = slices.Clone(s.nodes), slices.Clone(s.attached), slices.Clone(s.allows), slices.Clone(s.invites)
	r.pools = slices.Clone(s.pools)
	r.arena = slices.Clone(s.arena)
	r.derive()
	return r
}

func (r *State) derive() {
	for i := range r.slots {
		if slot(i) != slotGlobal {
			r.slots[i] = r.slots[i][:0]
		}
	}
	for k := range r.keys {
		key := &r.keys[k]
		r.keyIndex[key.ID] = KID(k)
		r.slots[slotSubjectEraHead] = append(r.slots[slotSubjectEraHead], uint32(NoEra))
		r.slots[slotSubjectCurrent] = append(r.slots[slotSubjectCurrent], uint32(NoKey))
		if key.Role != RoleSubject {
			continue
		}
		r.slots[slotSubjectCurrent][key.Owner] = uint32(k)
		if key.Owner == uint32(k) {
			r.subjects[uint64(r.labelID(r.Bytes(key.Label)))] = KID(k)
		}
	}
	for range r.eras {
		r.eraSlots()
	}
	for e := range r.eras {
		r.linkEra(EID(e))
	}
	var lifetimes []FID
	for f := range r.facts {
		r.rebuildFact(FID(f))
		if r.facts[f].Kind == FactNode && r.nodes[r.facts[f].Ext].LifetimeEnd != 0 {
			lifetimes = append(lifetimes, FID(f))
		}
	}
	slices.SortStableFunc(lifetimes, func(a, b FID) int { return cmp.Compare(r.lifetimeEnd(a), r.lifetimeEnd(b)) })
	next := NoFact
	for i := len(lifetimes) - 1; i >= 0; i-- {
		r.slots[slotFactNextLifetime][lifetimes[i]] = uint32(next)
		next = lifetimes[i]
	}
	r.slots[slotGlobal][lifetimeHead] = uint32(next)
	r.Release()
	r.dirty.control = true
}

func (r *State) rebuildFact(f FID) {
	fact := &r.facts[f]
	for _, sl := range [...]slot{slotNodeFactHead, slotFactNextOnNode, slotFactNextInvite, slotFactNextLifetime} {
		r.slots[sl] = append(r.slots[sl], uint32(NoFact))
	}
	r.slots[slotFactUncounted] = append(r.slots[slotFactUncounted], 0)
	if f == 0 || r.facts[f-1].RefAuthor != fact.RefAuthor || r.facts[f-1].RefCounter != fact.RefCounter {
		r.addRef(fact.RefAuthor, fact.RefCounter, uint32(f), 1)
	} else {
		e := r.refs[refKey(fact.RefAuthor, fact.RefCounter)]
		e.n++
		r.refs[refKey(fact.RefAuthor, fact.RefCounter)] = e
	}
	if fact.GoneAt == 0 {
		r.countFact(f, 1)
	}
	switch fact.Kind {
	case FactNode:
		n := &r.nodes[fact.Ext]
		scope := uint32(n.Subject)
		if !n.Personal {
			scope = r.pathNode(r.path(n.Area))
		}
		r.names[nameKey(n.Personal, scope, r.labelID(r.Bytes(n.Name)))] = f
		if n.HasIPv4 {
			r.ipv4[uint64(ipv4Key(n.IPv4))] = f
		}
	case FactTag, FactRoute:
		r.push(slotNodeFactHead, slotFactNextOnNode, uint32(r.attached[fact.Ext].Node), uint32(f))
	case FactInvite:
		r.push(slotEraInviteHead, slotFactNextInvite, uint32(fact.Basis), uint32(f))
	}
}

func (s *State) CheckDerived(t uint64) error {
	r := s.Rebuilt()
	m, rm := s.Mark(), r.Mark()
	defer s.Rollback(m)
	defer r.Rollback(rm)
	s.Advance(t)
	r.Advance(t)
	for k := range s.keys {
		if s.keys[k].ID != s.keys[k].derivedID() {
			return ErrDerived
		}
		id := s.keys[k].ID
		a, _ := s.KeyByID(id)
		b, _ := r.KeyByID(id)
		if a != b || (s.keys[k].Role == RoleSubject && s.Current(s.Subject(KID(k))) != r.Current(r.Subject(KID(k)))) {
			return ErrDerived
		}
		if s.keys[k].Role == RoleSubject && s.Subject(KID(k)) == KID(k) {
			label := s.Bytes(s.keys[k].Label)
			a, ta := s.SubjectByLabel(label, t)
			b, tb := r.SubjectByLabel(label, t)
			if a != b || ta != tb {
				return ErrDerived
			}
		}
	}
	for e := range s.eras {
		ref := op.EraRef{Counter: s.eras[e].RefCounter}
		if a := s.eras[e].RefAuthor; a != NoKey {
			ref.Author = s.keys[a].ID
		}
		a, _ := s.EraByRef(ref)
		b, _ := r.EraByRef(ref)
		if a != EID(e) || b != EID(e) || s.Usage(EID(e), t) != r.Usage(EID(e), t) {
			return ErrDerived
		}
	}
	for f := range s.facts {
		ref := s.ref(FID(f))
		a, _ := s.FactByRef(ref)
		b, _ := r.FactByRef(ref)
		if a != FID(f) || b != FID(f) {
			return ErrDerived
		}
		if s.facts[f].Kind != FactNode {
			continue
		}
		n := &s.nodes[s.facts[f].Ext]
		area := s.NodeArea(FID(f))
		ha, ta := s.NameHolder(n.Personal, n.Subject, area, s.Bytes(n.Name), t)
		hb, tb := r.NameHolder(n.Personal, n.Subject, area, s.Bytes(n.Name), t)
		if ha != hb || ta != tb {
			return ErrDerived
		}
		if n.HasIPv4 {
			ha, ta = s.IPv4Holder(n.IPv4, t)
			hb, tb = r.IPv4Holder(n.IPv4, t)
			if ha != hb || ta != tb {
				return ErrDerived
			}
		}
	}
	return s.CheckHash()
}

func (s *State) CheckHash() error {
	if s.AppHash() != s.fullHash() {
		return ErrDerived
	}
	return nil
}

func (s *State) fullHash() [32]byte {
	c := &State{control: s.control, keys: s.keys, eras: s.eras, facts: s.facts, nodes: s.nodes,
		attached: s.attached, allows: s.allows, invites: s.invites, pools: s.pools, arena: s.arena}
	c.dirty.control = true
	return c.Commit()
}

func (k *Key) derivedID() op.KeyID {
	return op.PubKey{Alg: k.Alg, Bytes: k.Raw()}.ID()
}
