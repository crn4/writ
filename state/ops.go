package state

import (
	"github.com/crn4/writ/op"
)

func newKey(pub op.PubKey, role Role, owner uint32) Key {
	return keyWithID(pub, pub.ID(), role, owner)
}

func keyWithID(pub op.PubKey, id op.KeyID, role Role, owner uint32) Key {
	k := Key{ID: id, Alg: pub.Alg, Role: role, Owner: owner}
	copy(k.Bytes[:], pub.Bytes)
	return k
}

func wireGuardKey(b *[op.WireGuardKeySize]byte, id op.KeyID, node FID) Key {
	k := Key{ID: id, Alg: op.X25519, Role: RoleWireGuard, Owner: uint32(node)}
	copy(k.Bytes[:], b[:])
	return k
}

func (s *State) Subject(k KID) KID {
	return KID(s.keys[k].Owner)
}

func (s *State) Current(subject KID) KID {
	return KID(s.slot(slotSubjectCurrent, uint32(subject)))
}

func (s *State) AddSubject(pub op.PubKey, label []byte) KID {
	key := newKey(pub, RoleSubject, uint32(len(s.keys)))
	key.Label = s.store(label)
	k := s.addKey(key)
	s.setSlot(slotSubjectCurrent, uint32(k), uint32(k))
	s.mapSet(mapSubjectLabels, uint64(s.labelID(label)), uint32(k))
	return k
}

func (s *State) SubjectByLabel(label []byte, t uint64) (KID, bool) {
	id, ok := s.findLabel(label)
	if !ok {
		return NoKey, false
	}
	k, ok := s.subjects[uint64(id)]
	return k, ok && s.labelTaken(k, t)
}

func (s *State) Rotate(subject KID, pub op.PubKey) KID {
	old := s.Current(subject)
	s.editKey(old).Dead = true
	k := s.addKey(newKey(pub, RoleSubject, uint32(subject)))
	s.setSlot(slotSubjectCurrent, uint32(subject), uint32(k))
	return k
}

func (s *State) counterHolder(author KID) KID {
	if s.keys[author].Role == RoleSubject {
		return s.Subject(author)
	}
	return author
}

func (s *State) DayCount(author KID, t uint64) uint32 {
	h := &s.keys[s.counterHolder(author)]
	if uint64(h.Day) != t/86400 {
		return 0
	}
	return h.DayCount
}

func (s *State) LastCounter(author KID) uint64 {
	if author == NoKey {
		return s.control.RootCounter
	}
	return s.keys[author].Counter
}

func (s *State) Touch(author KID, counter, t uint64, daily bool) {
	if author == NoKey {
		s.editControl().RootCounter = counter
		return
	}
	s.editKey(author).Counter = counter
	if !daily {
		return
	}
	n := s.DayCount(author, t) + 1
	h := s.editKey(s.counterHolder(author))
	h.Day, h.DayCount = uint32(t/86400), n
}

func (s *State) AddEra(e Era, caps []byte) EID {
	e.Caps = s.store(caps)
	id := s.addEra(e)
	s.linkEra(id)
	return id
}

func (s *State) linkEra(id EID) {
	e := &s.eras[id]
	s.addRef(e.RefAuthor, e.RefCounter, uint32(id)|eraBit, 1)
	if e.Issuer != NoEra {
		s.push(slotEraChildHead, slotEraNextSibling, uint32(e.Issuer), uint32(id))
	}
	s.push(slotSubjectEraHead, slotEraNextOfSubject, uint32(e.Subject), uint32(id))
}

func (s *State) ExtendEra(e EID, term uint64) {
	s.editEra(e).Term = term
}

func (s *State) CloseEra(e EID, t uint64) {
	s.editEra(e).ClosedAt = t
}

func (s *State) RevokeSubject(subject KID, t uint64) {
	s.editKey(subject).RevokedAt = t
	if cur := s.Current(subject); !s.keys[cur].Dead {
		s.editKey(cur).Dead = true
	}
	for e := EID(s.slot(slotSubjectEraHead, uint32(subject))); e != NoEra; e = EID(s.slot(slotEraNextOfSubject, uint32(e))) {
		if s.eras[e].ClosedAt == 0 {
			s.CloseEra(e, t)
		}
	}
}

func (s *State) AdoptEra(x, issuer EID, author KID, t uint64) {
	if old := s.eras[x].Issuer; old != NoEra {
		s.unlink(slotEraChildHead, slotEraNextSibling, uint32(old), uint32(x))
	}
	era := s.editEra(x)
	era.Issuer, era.Author = issuer, author
	if issuer != NoEra {
		s.push(slotEraChildHead, slotEraNextSibling, uint32(issuer), uint32(x))
	}
	s.retractInvites(x, t)
	for c := EID(s.slot(slotEraChildHead, uint32(x))); c != NoEra; c = EID(s.slot(slotEraNextSibling, uint32(c))) {
		s.retractInvites(c, t)
	}
}

func (s *State) retractInvites(e EID, t uint64) {
	for f := FID(s.slot(slotEraInviteHead, uint32(e))); f != NoFact; f = FID(s.slot(slotFactNextInvite, uint32(f))) {
		if s.facts[f].GoneAt == 0 {
			s.Retract(f, t)
		}
	}
}

type NodeSpec struct {
	Key         op.PubKey
	KeyID       op.KeyID
	WireGuard   [op.WireGuardKeySize]byte
	WireGuardID op.KeyID
	Personal    bool
	Subject     KID
	Area        op.Path
	Name        []byte
	HasIPv4     bool
	IPv4        [4]byte
	LifetimeEnd uint64
}

func nameKey(personal bool, scope uint32, label uint32) uint64 {
	if personal {
		return 1<<63 | uint64(scope)<<32 | uint64(label)
	}
	return uint64(scope)<<32 | uint64(label)
}

func (s *State) AddNode(f Fact, spec *NodeSpec) FID {
	fid := FID(len(s.facts))
	n := Node{Personal: spec.Personal, Subject: spec.Subject, HasIPv4: spec.HasIPv4, IPv4: spec.IPv4, LifetimeEnd: spec.LifetimeEnd}
	if spec.KeyID.IsRoot() || spec.WireGuardID.IsRoot() {
		panic("state: node key ids are required")
	}
	n.Key = s.addKey(keyWithID(spec.Key, spec.KeyID, RoleNode, uint32(fid)))
	n.WireGuard = s.addKey(wireGuardKey(&spec.WireGuard, spec.WireGuardID, fid))
	if !spec.Personal {
		n.Area = s.store(spec.Area.Bytes())
	}
	n.Name = s.store(spec.Name)
	s.addNode(f, n)
	s.countFact(fid, 1)
	scope := uint32(spec.Subject)
	if !spec.Personal {
		scope = s.pathNode(spec.Area)
	}
	s.mapSet(mapNames, nameKey(spec.Personal, scope, s.labelID(spec.Name)), uint32(fid))
	if spec.HasIPv4 {
		s.mapSet(mapIPv4, uint64(ipv4Key(spec.IPv4)), uint32(fid))
	}
	if spec.LifetimeEnd != 0 {
		s.scheduleExpiry(fid)
	}
	return fid
}

func ipv4Key(a [4]byte) uint32 {
	return uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
}

func (s *State) NameHolder(personal bool, subject KID, area op.Path, name []byte, t uint64) (FID, bool) {
	lid, ok := s.findLabel(name)
	if !ok {
		return NoFact, false
	}
	scope := uint32(subject)
	if !personal {
		if scope, ok = s.findPath(area); !ok {
			return NoFact, false
		}
	}
	f, ok := s.names[nameKey(personal, scope, lid)]
	return f, ok && s.nameTaken(f, t)
}

func (s *State) IPv4Holder(a [4]byte, t uint64) (FID, bool) {
	f, ok := s.ipv4[uint64(ipv4Key(a))]
	return f, ok && s.nameTaken(f, t)
}

func (s *State) AddTag(f Fact, node FID, tag op.Path) FID {
	f.Kind = FactTag
	id := s.addAttached(f, Attached{Node: node, Path: s.store(tag.Bytes())})
	s.attach(id, node)
	return id
}

func (s *State) AddRoute(f Fact, node FID, prefixes op.Prefixes) FID {
	f.Kind = FactRoute
	id := s.addAttached(f, Attached{Node: node, Prefixes: s.store(prefixes.Bytes())})
	s.attach(id, node)
	return id
}

func (s *State) attach(id, node FID) {
	s.countFact(id, 1)
	s.push(slotNodeFactHead, slotFactNextOnNode, uint32(node), uint32(id))
}

func (s *State) tagEnd(t op.Tag, subject KID) TagEnd {
	if t.Kind == op.UserTag {
		return TagEnd{User: true, Subject: subject}
	}
	return TagEnd{Path: s.store(t.Path.Bytes())}
}

func (s *State) AddAllow(f Fact, a *op.Fact, srcSubject, dstSubject KID) FID {
	id := s.addAllow(f, Allow{
		Source:      s.tagEnd(a.Source, srcSubject),
		Destination: s.tagEnd(a.Destination, dstSubject),
		Ports:       s.store(a.Ports.Bytes()),
		Prefixes:    s.store(a.Prefixes.Bytes()),
	})
	s.countFact(id, 1)
	return id
}

func (s *State) AddInvite(f Fact, v *op.Invite, nodeLifetime uint64) FID {
	fid := FID(len(s.facts))
	key := s.addKey(newKey(v.Key, RoleInvite, uint32(fid)))
	s.addInvite(f, Invite{
		Key:          key,
		Tags:         s.store(v.Tags.Bytes()),
		Owner:        s.store(v.Owner.Bytes()),
		Remaining:    v.Enrollments,
		Expiry:       v.Expiry,
		NodeLifetime: nodeLifetime,
	})
	s.countFact(fid, 1)
	s.push(slotEraInviteHead, slotFactNextInvite, uint32(f.Basis), uint32(fid))
	return fid
}

func (s *State) AddPool(f Fact, p *op.Pool) FID {
	fid := FID(len(s.facts))
	key := s.addKey(newKey(p.Key, RolePool, uint32(fid)))
	s.addPool(f, Pool{Key: key, Area: s.store(p.Owner.Bytes()), MemberLimit: p.MemberLimit})
	s.countFact(fid, 1)
	return fid
}

func (s *State) UseInvite(f FID) {
	s.editInvite(f).Remaining--
}

func (s *State) RegisterFacts(author KID, counter uint64, first FID, n uint32) {
	s.addRef(author, counter, uint32(first), n)
}

func (s *State) Retract(f FID, t uint64) {
	s.countFact(f, -1)
	s.editFact(f).GoneAt = t
}

func (s *State) Retire(f FID, t uint64) {
	s.Retract(f, t)
	s.retireNodeFacts(f, t)
	s.editKey(s.HolderKey(f)).Dead = true
}

func (s *State) AdoptFact(f FID, basis EID, author KID) {
	s.countFact(f, -1)
	fact := s.editFact(f)
	fact.Basis, fact.Author, fact.ViaInvite = basis, author, false
	s.countFact(f, 1)
}

func (s *State) SetAnchors(remove *op.Validators, add *op.Anchors) {
	c := s.editControl()
	next := make([]Anchor, 0, len(c.Anchors)+add.Len())
	for _, a := range c.Anchors {
		gone := false
		for r := remove.Cursor(); r.Next() && !gone; {
			gone = r.ValidatorKey() == a.Validator
		}
		if !gone {
			next = append(next, a)
		}
	}
	for a := add.Cursor(); a.Next(); {
		anchor := a.Anchor()
		next = append(next, Anchor{Validator: anchor.Validator, Freshness: s.addKey(newKey(anchor.Freshness, RoleFreshness, 0))})
	}
	c.Anchors = next
}

func (s *State) SetRootKeys(keys *op.PubKeys, threshold uint8) {
	c := s.editControl()
	for _, k := range c.RootKeys {
		s.editKey(k).Dead = true
	}
	next := make([]KID, 0, keys.Len())
	for k := keys.Cursor(); k.Next(); {
		next = append(next, s.addKey(newKey(k.PubKey(), RoleRoot, 0)))
	}
	c.RootKeys, c.Threshold = next, threshold
}

func (s *State) Regenesis(chainID []byte, appVersion uint64, anchors []op.Anchor) {
	c := s.editControl()
	next := make([]Anchor, 0, len(anchors))
	for _, a := range anchors {
		kid, ok := s.keyIndex[a.Freshness.ID()]
		if !ok {
			kid = s.addKey(newKey(a.Freshness, RoleFreshness, 0))
		}
		next = append(next, Anchor{Validator: a.Validator, Freshness: kid})
	}
	c.ChainID, c.AppVersion, c.Regenesis, c.Anchors = append([]byte(nil), chainID...), appVersion, c.Regenesis+1, next
}
