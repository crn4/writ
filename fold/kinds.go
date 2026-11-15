package fold

import (
	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func (f *Fold) kind(x *ctx) error {
	o := &x.e.Op
	if !o.HasEra && x.subject != state.NoKey && !eraless(o) {
		return ErrAuthor
	}
	switch o.Kind {
	case op.KindGrant:
		return f.grant(x, &o.Body.Grant)
	case op.KindExtend:
		return f.extend(x, &o.Body.Extend)
	case op.KindRevokeEra:
		return f.revokeEra(x, &o.Body.RevokeEra)
	case op.KindRevokeSubject:
		return f.revokeSubject(x, &o.Body.RevokeSubject)
	case op.KindEnroll:
		return f.enroll(x, &o.Body.Enroll)
	case op.KindPool:
		return f.pool(x, &o.Body.Pool)
	case op.KindAssert:
		return f.assert(x, &o.Body.Assert.Fact)
	case op.KindRetract:
		return f.retract(x, &o.Body.Retract)
	case op.KindRetire:
		return f.retire(x, &o.Body.Retire)
	case op.KindAdopt:
		return f.adopt(x, &o.Body.Adopt)
	case op.KindAnchorSet:
		return f.anchorSet(x, &o.Body.AnchorSet)
	case op.KindRootKeys:
		return f.rootKeys(x, &o.Body.RootKeys)
	case op.KindUpgrade:
		return f.upgrade(x, &o.Body.Upgrade)
	}
	return ErrState
}

func eraless(o *op.Op) bool {
	switch o.Kind {
	case op.KindRevokeEra, op.KindRevokeSubject, op.KindRetire:
		return true
	}
	return false
}

func (f *Fold) newKey(k op.PubKey) bool {
	_, taken := f.s.KeyByID(k.ID())
	return !taken
}

func (f *Fold) grant(x *ctx, g *op.Grant) error {
	s := f.s
	var subject state.KID
	existing, known := s.KeyByID(g.Subject.ID())
	switch {
	case known:
		k := s.Key(existing)
		if k.Role != state.RoleSubject || g.Label != nil {
			return ErrState
		}
		subject = existing
		if k.RevokedAt != 0 {
			return ErrState
		}
	case g.Label == nil:
		return ErrState
	default:
		if _, taken := s.SubjectByLabel(g.Label, x.t); taken {
			return ErrTaken
		}
	}
	a := x.actor()
	if known && a.Self(subject) {
		return ErrRight
	}
	if !authz.GrantTerm(g, x.t) {
		return ErrState
	}
	issuer := state.NoEra
	if !a.Root {
		if !a.Member() || !f.rules.Issue(a, s.Era(x.era), g) {
			return ErrRight
		}
		if !f.rules.Fits(x.era, x.t, authz.Need{Facts: 1}) {
			return ErrLimit
		}
		issuer = x.era
	}
	if !known {
		subject = s.AddSubject(g.Subject, g.Label)
	}
	s.AddEra(state.Era{
		RefAuthor: x.author, RefCounter: x.e.Op.Counter, Subject: subject, Issuer: issuer, Author: x.subject,
		NodeLimit: g.NodeLimit, DeviceLimit: g.DeviceLimit, FactLimit: g.FactLimit, Term: g.Term,
	}, g.Caps.Bytes())
	x.cosigner(g.Subject.Alg, g.Subject.Bytes)
	return nil
}

func (f *Fold) extend(x *ctx, b *op.Extend) error {
	e, ok := f.s.EraByRef(b.Era)
	if !ok {
		return ErrRef
	}
	era := f.s.Era(e)
	if !authz.Extend(x.actor(), era.Issuer) {
		return ErrRight
	}
	if !authz.ExtendTerm(f.s.Alive(e, x.t), era.Term, b.Term) {
		return ErrState
	}
	f.s.ExtendEra(e, b.Term)
	return nil
}

func (f *Fold) revokeEra(x *ctx, b *op.RevokeEra) error {
	e, ok := f.s.EraByRef(b.Era)
	if !ok {
		return ErrRef
	}
	if !f.s.OwnAlive(e, x.t) {
		return ErrState
	}
	if !authz.RevokeEra(x.actor(), f.s.Era(e)) {
		return ErrRight
	}
	f.s.CloseEra(e, x.t)
	return nil
}

func (f *Fold) revokeSubject(x *ctx, b *op.RevokeSubject) error {
	k, ok := f.rules.SubjectKey(b.Subject)
	if !ok {
		return ErrRef
	}
	if f.s.Key(k).RevokedAt != 0 {
		return ErrState
	}
	if !authz.RevokeSubject(x.actor(), k) {
		return ErrRight
	}
	f.s.RevokeSubject(k, x.t)
	return nil
}
