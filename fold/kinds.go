package fold

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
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
	case op.KindRotate:
		return f.rotate(x, &o.Body.Rotate)
	case op.KindEnroll:
		return f.enroll(x, &o.Body.Enroll)
	case op.KindInvite:
		return f.invite(x, &o.Body.Invite)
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

func (f *Fold) root(x *ctx) bool {
	return x.e.Op.Author.IsRoot()
}

func (f *Fold) member(x *ctx) bool {
	return x.subject != state.NoKey && x.era != state.NoEra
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
		if k.Role != state.RoleSubject || s.Current(s.Subject(existing)) != existing || g.Label != nil {
			return ErrState
		}
		subject = s.Subject(existing)
		if s.Key(subject).RevokedAt != 0 {
			return ErrState
		}
	case g.Label == nil:
		return ErrState
	default:
		if _, taken := s.SubjectByLabel(g.Label, x.t); taken {
			return ErrTaken
		}
	}
	if known && subject == x.subject {
		return ErrRight
	}
	if g.Term <= x.t {
		return ErrState
	}
	issuer := state.NoEra
	if !f.root(x) {
		if !f.member(x) || g.Guards.Len() > 0 {
			return ErrRight
		}
		e := s.Era(x.era)
		caps := f.caps(x.era)
		if _, ok := caps.Find(op.ActGrant); !ok || e.Issuer != state.NoEra || !caps.Contains(g.Caps) ||
			g.NodeLimit > e.NodeLimit || g.DeviceLimit > e.DeviceLimit || g.FactLimit > e.FactLimit {
			return ErrRight
		}
		if !f.fits(x.era, x.t, need{facts: 1}) {
			return ErrLimit
		}
		issuer = x.era
	}
	var guards [params.GuardsCap]state.KID
	if g.Guards.Len() > s.Params().MaxGuards {
		return ErrRight
	}
	n := 0
	for c := g.Guards.Cursor(); c.Next(); n++ {
		k, ok := s.KeyByID(c.KeyID())
		if !ok || s.Key(k).Role != state.RoleSubject || s.Subject(k) != k || s.Key(k).RevokedAt != 0 {
			return ErrRef
		}
		guards[n] = k
	}
	if !known {
		subject = s.AddSubject(g.Subject, g.Label)
	}
	s.AddEra(state.Era{
		RefAuthor: x.author, RefCounter: x.e.Op.Counter, Subject: subject, Issuer: issuer, Author: x.subject,
		NodeLimit: g.NodeLimit, DeviceLimit: g.DeviceLimit, FactLimit: g.FactLimit, Term: g.Term,
		Guards: guards, NGuards: uint8(n),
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
	if era.Issuer != x.era || (!f.root(x) && !f.member(x)) {
		return ErrRight
	}
	if !f.s.Alive(e, x.t) || b.Term <= era.Term {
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
	era := f.s.Era(e)
	if !f.s.OwnAlive(e, x.t) {
		return ErrState
	}
	switch {
	case f.root(x):
	case x.era != state.NoEra:
		if era.Issuer != x.era {
			return ErrRight
		}
	case era.Subject == x.subject:
	default:
		guard := false
		for _, g := range era.Guards[:era.NGuards] {
			guard = guard || g == x.subject
		}
		if !guard {
			return ErrRight
		}
	}
	f.s.CloseEra(e, x.t)
	return nil
}

func (f *Fold) revokeSubject(x *ctx, b *op.RevokeSubject) error {
	k, ok := f.s.KeyByID(b.Subject)
	if !ok || f.s.Key(k).Role != state.RoleSubject || f.s.Subject(k) != k {
		return ErrRef
	}
	if f.s.Key(k).RevokedAt != 0 {
		return ErrState
	}
	if !f.root(x) && (x.subject != k || x.era != state.NoEra) {
		return ErrRight
	}
	f.s.RevokeSubject(k, x.t)
	return nil
}

func (f *Fold) rotate(x *ctx, b *op.Rotate) error {
	if !f.member(x) {
		return ErrRight
	}
	if !f.newKey(b.New) {
		return ErrTaken
	}
	f.s.Rotate(x.subject, b.New)
	x.cosigner(b.New.Alg, b.New.Bytes)
	return nil
}
