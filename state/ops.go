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

func (s *State) AddSubject(pub op.PubKey, label []byte) KID {
	key := newKey(pub, RoleSubject, uint32(len(s.keys)))
	key.Label = s.store(label)
	k := s.addKey(key)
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

func (s *State) DayCount(author KID, t uint64) uint32 {
	k := &s.keys[author]
	if uint64(k.Day) != t/86400 {
		return 0
	}
	return k.DayCount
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
	n := s.DayCount(author, t) + 1
	k := s.editKey(author)
	k.Counter = counter
	if daily {
		k.Day, k.DayCount = uint32(t/86400), n
	}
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
	key := s.editKey(subject)
	key.RevokedAt, key.Dead = t, true
	for e := EID(s.slot(slotSubjectEraHead, uint32(subject))); e != NoEra; e = EID(s.slot(slotEraNextOfSubject, uint32(e))) {
		if s.eras[e].ClosedAt == 0 {
			s.CloseEra(e, t)
		}
	}
}

func (s *State) AdoptEra(x, issuer EID, author KID) {
	if old := s.eras[x].Issuer; old != NoEra {
		s.unlink(slotEraChildHead, slotEraNextSibling, uint32(old), uint32(x))
	}
	era := s.editEra(x)
	era.Issuer, era.Author = issuer, author
	if issuer != NoEra {
		s.push(slotEraChildHead, slotEraNextSibling, uint32(issuer), uint32(x))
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
}

func nameKey(personal bool, scope uint32, label uint32) uint64 {
	if personal {
		return 1<<63 | uint64(scope)<<32 | uint64(label)
	}
	return uint64(scope)<<32 | uint64(label)
}

func (s *State) AddNode(f Fact, spec *NodeSpec) FID {
	fid := FID(len(s.facts))
	n := Node{Personal: spec.Personal, Subject: spec.Subject, HasIPv4: spec.HasIPv4, IPv4: spec.IPv4}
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

func (s *State) AddRoute(f Fact, node FID, prefixes op.Prefixes, dns op.Addresses) FID {
	f.Kind = FactRoute
	a := Attached{Node: node, Prefixes: s.store(prefixes.Bytes())}
	if dns.Len() > 0 {
		a.DNS = s.store(dns.Bytes())
	}
	id := s.addAttached(f, a)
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

func (s *State) AddPool(f Fact, p *op.Pool) FID {
	fid := FID(len(s.facts))
	key := s.addKey(newKey(p.Key, RolePool, uint32(fid)))
	s.addPool(f, Pool{Key: key, Area: s.store(p.Owner.Bytes()), MemberLimit: p.MemberLimit})
	s.countFact(fid, 1)
	return fid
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
	fact.Basis, fact.Author = basis, author
	s.countFact(f, 1)
}

func (s *State) SetAnchors(remove *op.Validators, add *op.Anchors, since uint64) {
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
		a := Anchor{Validator: anchor.Validator, Freshness: s.addKey(newKey(anchor.Freshness, RoleFreshness, 0))}
		if anchor.HasEndpoint {
			a.Endpoint, a.Since = anchor.Endpoint, since
		}
		next = append(next, a)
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
		anchor := Anchor{Validator: a.Validator, Freshness: kid}
		if a.HasEndpoint {
			anchor.Endpoint = a.Endpoint
		}
		next = append(next, anchor)
	}
	c.ChainID, c.AppVersion, c.Regenesis, c.Anchors = append([]byte(nil), chainID...), appVersion, c.Regenesis+1, next
	c.Next, c.At = 0, 0
}

func (s *State) SetUpgrade(t, next, at uint64) {
	c := s.editControl()
	c.AppVersion, c.Next, c.At = c.Version(t), next, at
}
