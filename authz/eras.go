package authz

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type Actor struct {
	Root    bool
	Author  state.KID
	Subject state.KID
	Era     state.EID
}

func (a Actor) Member() bool {
	return a.Subject != state.NoKey && a.Era != state.NoEra
}

func (a Actor) Self(subject state.KID) bool {
	return subject != state.NoKey && subject == a.Subject
}

type Verdict uint8

const (
	OK Verdict = iota
	NoRight
	BadState
	BadRef
)

type Need struct {
	Nodes, Devices, Facts uint32
}

func (r *Rules) Fits(e state.EID, t uint64, n Need) bool {
	for x := e; x != state.NoEra; x = r.s.Era(x).Issuer {
		u, era := r.s.Usage(x, t), r.s.Era(x)
		if uint64(u.Nodes)+uint64(n.Nodes) > uint64(era.NodeLimit) || u.Facts+n.Facts > era.FactLimit {
			return false
		}
		if x == e && u.Devices+n.Devices > era.DeviceLimit {
			return false
		}
	}
	return true
}

func Entitled(a Actor, basis, issuer state.EID) bool {
	if a.Root {
		return true
	}
	return a.Member() && (basis == a.Era || issuer == a.Era)
}

func (r *Rules) SubjectKey(id op.KeyID) (state.KID, bool) {
	k, ok := r.s.KeyByID(id)
	if !ok || r.s.Key(k).Role != state.RoleSubject || r.s.Subject(k) != k {
		return state.NoKey, false
	}
	return k, true
}

func GrantTerm(g *op.Grant, t uint64) bool {
	return g.Term > t
}

func (r *Rules) Issue(a Actor, mine state.Era, g *op.Grant) bool {
	if !a.Member() || g.Guards.Len() > 0 {
		return false
	}
	caps, _ := op.ParseCaps(r.s.Bytes(mine.Caps))
	_, ok := caps.Find(op.ActGrant)
	return ok && mine.Issuer == state.NoEra && caps.Contains(g.Caps) &&
		g.NodeLimit <= mine.NodeLimit && g.DeviceLimit <= mine.DeviceLimit && g.FactLimit <= mine.FactLimit
}

func (r *Rules) GuardCount(g *op.Grant) bool {
	return g.Guards.Len() <= r.s.Params().MaxGuards
}

func Guard(subject state.Key, live bool) bool {
	return live && subject.RevokedAt == 0
}

func Extend(a Actor, issuer state.EID) bool {
	return issuer == a.Era && (a.Root || a.Member())
}

func ExtendTerm(alive bool, current, term uint64) bool {
	return alive && term > current
}

func RevokeEra(a Actor, era state.Era) bool {
	switch {
	case a.Root:
	case a.Era != state.NoEra:
		return era.Issuer == a.Era
	case era.Subject == a.Subject:
	default:
		guard := false
		for _, g := range era.Guards[:era.NGuards] {
			guard = guard || g == a.Subject
		}
		return guard
	}
	return true
}

func RevokeSubject(a Actor, subject state.KID) bool {
	return a.Root || subject == a.Subject && a.Era == state.NoEra
}

func Adoptable(a Actor, era state.Era, orphan bool, subject state.Key) bool {
	return orphan && era.Subject != a.Subject && subject.RevokedAt == 0
}

func (r *Rules) AdoptEra(a Actor, mine, era state.Era) bool {
	if mine.Issuer != state.NoEra || !r.Caps(a.Era).Has(op.ActGrant) {
		return false
	}
	have, _ := op.ParseCaps(r.s.Bytes(mine.Caps))
	want, _ := op.ParseCaps(r.s.Bytes(era.Caps))
	return have.Contains(want) &&
		era.NodeLimit <= mine.NodeLimit && era.DeviceLimit <= mine.DeviceLimit && era.FactLimit <= mine.FactLimit
}
