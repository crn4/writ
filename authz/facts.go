package authz

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func InviteOpen(live bool, v state.Invite, t uint64) bool {
	return live && t < v.Expiry && v.Remaining != 0
}

func (r *Rules) EnrollOwn(a Actor, owner state.KID, tags op.Paths) bool {
	c := r.Caps(a.Era)
	if owner != a.Subject || !c.Has(op.ActEnrollOwn) {
		return false
	}
	for t := tags.Cursor(); t.Next(); {
		if !c.Covers(op.ActEnrollOwn, t.Path()) {
			return false
		}
	}
	return true
}

func (r *Rules) EnrollArea(a Actor, area op.Path, tags op.Paths) bool {
	return r.Caps(a.Era).CoversAll(op.ActEnroll, area, tags)
}

func Replace(a Actor, old state.Node, area op.Path, basis, issuer state.EID, spec *state.NodeSpec) bool {
	if old.Personal != spec.Personal || (old.Personal && old.Subject != spec.Subject) ||
		(!old.Personal && !area.Equal(spec.Area)) {
		return false
	}
	return Entitled(a, basis, issuer) || old.Personal && old.Subject == a.Subject
}

func (r *Rules) Invite(a Actor, b *op.Invite) bool {
	return a.Member() && r.Caps(a.Era).CoversAll(op.ActInvite, b.Owner, b.Tags)
}

func (r *Rules) Pool(a Actor, b *op.Pool) bool {
	return a.Member() && r.Caps(a.Era).CoversAll(op.ActPool, b.Owner, b.Tags)
}

func (r *Rules) SubjectOf(t op.Tag) state.KID {
	if t.Kind != op.UserTag {
		return state.NoKey
	}
	k, _ := r.SubjectKey(t.Subject)
	return k
}

func (r *Rules) FactRight(a Actor, b *op.Fact, node state.FID) Verdict {
	s, c, subject := r.s, r.Caps(a.Era), a.Subject
	switch b.Kind {
	case op.FactTag, op.FactRoute:
		if s.Fact(node).Kind == state.FactPool {
			return r.poolTagRight(c, node, b)
		}
		n := s.Node(node)
		if n.Personal {
			if n.Subject != subject {
				return NoRight
			}
			if b.Kind == op.FactRoute && !c.Has(op.ActRouteOwn) || b.Kind == op.FactTag && !c.Covers(op.ActEnrollOwn, b.Tag) {
				return NoRight
			}
			return OK
		}
		if b.Kind == op.FactTag && !c.Covers(op.ActEnroll, s.NodeArea(node), b.Tag) {
			return NoRight
		}
		if b.Kind == op.FactRoute && !c.Covers(op.ActRoute, s.NodeArea(node)) {
			return NoRight
		}
		return OK
	}
	if b.Source.Kind == op.UserTag && r.SubjectOf(b.Source) == state.NoKey {
		return BadRef
	}
	if b.Destination.Kind == op.UserTag {
		if r.SubjectOf(b.Destination) != subject || !c.Has(op.ActEnrollOwn) || b.Prefixes.Len() > 0 && !c.Has(op.ActRouteOwn) {
			return NoRight
		}
		return OK
	}
	if !c.Covers(op.ActRule, b.Destination.Path) {
		return NoRight
	}
	if b.Prefixes.Len() > 0 && !c.Covers(op.ActRoute, b.Destination.Path) {
		return NoRight
	}
	return OK
}

func (r *Rules) poolTagRight(c *Caps, pool state.FID, b *op.Fact) Verdict {
	if b.Kind != op.FactTag {
		return BadState
	}
	if !c.Covers(op.ActPool, r.s.PoolArea(pool), b.Tag) {
		return NoRight
	}
	return OK
}

func (r *Rules) Target(b *op.Fact) (state.FID, Verdict) {
	if b.Kind != op.FactTag && b.Kind != op.FactRoute {
		return state.NoFact, OK
	}
	node, ok := r.s.FactByRef(b.Node)
	if !ok {
		return state.NoFact, BadRef
	}
	return node, OK
}

func (r *Rules) AdoptFact(a Actor, id state.FID) Verdict {
	s, c := r.s, r.Caps(a.Era)
	switch s.Fact(id).Kind {
	case state.FactNode:
		n := s.Node(id)
		if n.Personal {
			if n.Subject != a.Subject || !c.Has(op.ActEnrollOwn) {
				return NoRight
			}
			return OK
		}
		if !c.Covers(op.ActEnroll, s.NodeArea(id)) {
			return NoRight
		}
		return OK
	case state.FactPool:
		if !c.Covers(op.ActPool, s.PoolArea(id)) {
			return NoRight
		}
		return OK
	case state.FactTag, state.FactRoute, state.FactAllow:
		b := s.FactAsOp(id)
		node, v := r.Target(&b)
		if v != OK {
			return v
		}
		return r.FactRight(a, &b, node)
	}
	return BadState
}

func (r *Rules) AdoptNeed(id state.FID) Need {
	n := Need{Facts: 1}
	switch r.s.Fact(id).Kind {
	case state.FactNode:
		n.Nodes = 1
		if r.s.Node(id).Personal {
			n.Devices = 1
		}
	case state.FactPool:
		n.Nodes = r.s.Pool(id).MemberLimit
	}
	return n
}

func (r *Rules) OwnDevice(a Actor, id state.FID) bool {
	if r.s.Fact(id).Kind != state.FactNode {
		return false
	}
	n := r.s.Node(id)
	return n.Personal && n.Subject == a.Subject
}

func (r *Rules) Retire(a Actor, id state.FID, basis, issuer state.EID) bool {
	switch {
	case a.Author == r.s.HolderKey(id):
		return true
	case a.Era == state.NoEra && !a.Root:
		return r.OwnDevice(a, id)
	}
	return Entitled(a, basis, issuer)
}
