package state

import "github.com/crn4/writ/op"

func (s *State) EraCaps(e EID) []byte {
	return s.Bytes(s.eras[e].Caps)
}

func (s *State) path(sp span) op.Path {
	p, _ := op.ParsePath(s.Bytes(sp))
	return p
}

func (s *State) NodeArea(f FID) op.Path {
	return s.path(s.nodes[s.facts[f].Ext].Area)
}

func (s *State) PoolArea(f FID) op.Path {
	return s.path(s.pools[s.facts[f].Ext].Area)
}

func (s *State) HolderKey(f FID) KID {
	if fact := &s.facts[f]; fact.Kind == FactPool {
		return s.pools[fact.Ext].Key
	}
	return s.nodes[s.facts[f].Ext].Key
}

func (s *State) InviteOwner(f FID) op.Path {
	return s.path(s.invites[s.facts[f].Ext].Owner)
}

func (s *State) InviteTags(f FID) op.Paths {
	p, _ := op.ParsePaths(s.Bytes(s.invites[s.facts[f].Ext].Tags))
	return p
}

func (s *State) tag(t *TagEnd) op.Tag {
	if t.User {
		return op.Tag{Kind: op.UserTag, Subject: s.keys[t.Subject].ID}
	}
	return op.Tag{Kind: op.PathTag, Path: s.path(t.Path)}
}

func (s *State) ref(f FID) op.FactRef {
	fact := &s.facts[f]
	r := op.FactRef{Counter: fact.RefCounter, Index: fact.RefIndex}
	if fact.RefAuthor != NoKey {
		r.Author = s.keys[fact.RefAuthor].ID
	}
	return r
}

func (s *State) FactAsOp(f FID) op.Fact {
	fact := &s.facts[f]
	switch fact.Kind {
	case FactTag:
		a := &s.attached[fact.Ext]
		return op.Fact{Kind: op.FactTag, Node: s.ref(a.Node), Tag: s.path(a.Path)}
	case FactRoute:
		a := &s.attached[fact.Ext]
		p, _ := op.ParsePrefixes(s.Bytes(a.Prefixes))
		return op.Fact{Kind: op.FactRoute, Node: s.ref(a.Node), Prefixes: p}
	}
	a := &s.allows[fact.Ext]
	ports, _ := op.ParsePortRanges(s.Bytes(a.Ports))
	prefixes, _ := op.ParsePrefixes(s.Bytes(a.Prefixes))
	return op.Fact{Kind: op.FactAllow, Source: s.tag(&a.Source), Destination: s.tag(&a.Destination), Ports: ports, Prefixes: prefixes}
}
