package state

import "errors"

var ErrUnique = errors.New("state: a name, address or label is held twice")

func (s *State) CheckUnique(t uint64) error {
	for f := range s.facts {
		if s.facts[f].Kind != FactNode {
			continue
		}
		n := &s.nodes[s.facts[f].Ext]
		k, ok := s.nodeNameKey(n)
		if !ok || !s.sole(s.names, k, FID(f), t) {
			return ErrUnique
		}
		if n.HasIPv4 && !s.sole(s.ipv4, uint64(ipv4Key(n.IPv4)), FID(f), t) {
			return ErrUnique
		}
	}
	for k := range s.keys {
		key := &s.keys[k]
		if key.Role != RoleSubject || key.Owner != uint32(k) {
			continue
		}
		id, ok := s.findLabel(s.Bytes(key.Label))
		holder, held := s.subjects[uint64(id)]
		if !ok || !held || holder != KID(k) && s.labelTaken(KID(k), t) {
			return ErrUnique
		}
	}
	return nil
}

func (s *State) nodeNameKey(n *Node) (uint64, bool) {
	label, ok := s.findLabel(s.Bytes(n.Name))
	if !ok {
		return 0, false
	}
	scope := uint32(n.Subject)
	if !n.Personal {
		if scope, ok = s.findPath(s.path(n.Area)); !ok {
			return 0, false
		}
	}
	return nameKey(n.Personal, scope, label), true
}

func (s *State) sole(m map[uint64]FID, k uint64, f FID, t uint64) bool {
	h, ok := m[k]
	return ok && (h == f || t >= s.NodeRemoval(f))
}
