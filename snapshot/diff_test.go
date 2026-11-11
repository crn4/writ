package snapshot

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const (
	sdMaxOps = 6
	sdMaxT   = 9
	sdFake   = 9
	sdShards = 4
)

const (
	sdRandom = iota
	sdDefect
	sdUnforged
)

var (
	sdSubjects  = []string{"A", "B", "U"}
	sdAreas     = []string{"t1", "t2"}
	sdThiefKeys = map[string]bool{"A1": true, "r1": true, "T1": true, "n3": true, "n4": true}
	sdKeyNames  = []string{"r1", "r2", "A1", "B1", "U1", "T1", "n1", "n2", "n3", "n4"}
	sdENR       = []opgen.Cap{{Act: "enroll", Area: "t1"}, {Act: "rule", Area: "t1"}}
	sdOWN       = []opgen.Cap{{Act: "own", Area: "t1"}, {Act: "rule", Area: "t1"}}
	sdPOOL      = []opgen.Cap{{Act: "pool", Area: "t1"}, {Act: "rule", Area: "t1"}}
	sdErrs      = []struct {
		name string
		err  error
	}{
		{"ErrHeader", ErrHeader}, {"ErrChunk", ErrChunk}, {"ErrState", ErrState}, {"ErrMeta", ErrMeta}, {"ErrSequence", ErrSequence},
		{"ErrOpChain", ErrOpChain}, {"ErrOpNotAfter", ErrOpNotAfter}, {"ErrOpKind", ErrOpKind}, {"ErrOpAuthor", ErrOpAuthor},
		{"ErrOpCounter", ErrOpCounter}, {"ErrOpDuplicate", ErrOpDuplicate}, {"ErrOpRef", ErrOpRef}, {"ErrOpKey", ErrOpKey},
		{"ErrControlSig", ErrControlSig}, {"ErrControlEnd", ErrControlEnd}, {"ErrTimeline", ErrTimeline}, {"ErrGenesisDoc", ErrGenesisDoc},
		{"ErrOpSigner", ErrOpSigner}, {"ErrOpSignature", ErrOpSignature}, {"ErrRecordOps", ErrRecordOps}, {"ErrOpRight", ErrOpRight},
		{"ErrOrphan", ErrOrphan}, {"ErrBinding", ErrBinding}, {"ErrNarrow", ErrNarrow}, {"ErrLimitNow", ErrLimitNow},
		{"ErrUniqueNow", ErrUniqueNow}, {"ErrAnchorsPrev", ErrAnchorsPrev}, {"ErrHead", ErrHead},
	}
	sdHonestKinds = []sdWeight{{"grant", 6}, {"extend", 2}, {"revokeEra", 3}, {"revokeSubj", 1}, {"enroll", 4}, {"pool", 2},
		{"allow", 3}, {"retract", 1}, {"retire", 2}, {"adoptEra", 5}, {"adoptFact", 4}, {"rootKeys", 1}}
	sdThiefKinds = []sdWeight{{"grant", 3}, {"extend", 2}, {"revokeEra", 2}, {"revokeSubj", 1}, {"enroll", 3}, {"pool", 1},
		{"allow", 2}, {"retract", 1}, {"retire", 1}, {"adoptEra", 4}, {"adoptFact", 3}, {"rootKeys", 1}}
	sdForgKinds = []sdWeight{{"force", 30}, {"time", 6}, {"drop", 7}, {"close", 7}, {"erase", 5}, {"unclose", 4}, {"term", 5},
		{"issuer", 4}, {"caps", 4}, {"lim", 4}, {"basis", 4}, {"key", 3}, {"ungo", 4}, {"unrevoke", 3}, {"fake", 5}, {"farea", 3},
		{"fdst", 2}, {"esubj", 2}, {"carry", 3}}
	sdTemplates = []struct {
		name string
		run  func(g *sdGen)
	}{
		{"caps", (*sdGen).tCaps}, {"self", (*sdGen).tSelf}, {"foreign", (*sdGen).tForeign},
		{"extendDead", (*sdGen).tExtendDead}, {"lateAdopt", (*sdGen).tLateAdopt}, {"ownDead", (*sdGen).tOwnDead},
		{"revokedSubject", (*sdGen).tRevokedSubject}, {"issuerNow", (*sdGen).tIssuerNow}, {"area", (*sdGen).tArea},
		{"adoptRight", (*sdGen).tAdoptRight}, {"revokeRight", (*sdGen).tRevokeRight}, {"revokeDeadAuthor", (*sdGen).tRevokeDeadAuthor},
		{"revokeUnchecked", (*sdGen).tRevokeUnchecked}, {"revokedKey", (*sdGen).tRevokedKey}, {"rootCounter", (*sdGen).tRootCounter},
		{"missingEra", (*sdGen).tMissingEra}, {"carry", (*sdGen).tCarry}, {"factFields", (*sdGen).tFactFields},
		{"eraSubject", (*sdGen).tEraSubject}, {"rootCosig", (*sdGen).tRootCosig}, {"adoptChain", (*sdGen).tAdoptChain},
		{"cosig", (*sdGen).tCosig}, {"inclusion", (*sdGen).tInclusion}, {"revokeReorder", (*sdGen).tRevokeReorder},
		{"revokeTwice", (*sdGen).tRevokeTwice}, {"revokeSubjEra", (*sdGen).tRevokeSubjEra}, {"ghostEra", (*sdGen).tGhostEra},
		{"shortExtend", (*sdGen).tShortExtend},
	}
)

type sdWeight struct {
	k string
	w int
}

type sdStep struct {
	tick  bool
	thief bool
	by    string
	ch    int
	co    string
	p     opgen.P
	sop   *opgen.SOp
}

type sdForg struct {
	k    string
	a, b int
	s    string
}

type sdEntry struct {
	id, tau int
}

type sdRef struct {
	kid     state.KID
	counter uint64
}

type sdOp struct {
	id, era, x, ch, tm, term int
	k, by, key, co, subj     string
	area, dst                string
	caps                     []opgen.Cap
	lim                      uint32
	signers                  []string
	thief, applied           bool
	author                   op.KeyID
	counter                  uint64
	tx                       []byte
}

type sdGen struct {
	rng     *rand.Rand
	uKey    string
	steps   []sdStep
	n       *opgen.Net
	kind    string
	plan    []sdForg
	planned bool
	broken  bool
}

func (g *sdGen) pick(n int) int { return g.rng.IntN(n) }

func (g *sdGen) chance(p int) bool { return g.rng.IntN(100) < p }

func (g *sdGen) weighted(ws []sdWeight) string {
	total := 0
	for _, w := range ws {
		total += w.w
	}
	k := g.pick(total)
	for _, w := range ws {
		if k < w.w {
			return w.k
		}
		k -= w.w
	}
	return ws[len(ws)-1].k
}

func sdOne[T any](g *sdGen, xs []T) (T, bool) {
	var zero T
	if len(xs) == 0 {
		return zero, false
	}
	return xs[g.pick(len(xs))], true
}

func sdSigned(steps []sdStep) []sdStep {
	var out []sdStep
	for _, s := range steps {
		if !s.tick {
			out = append(out, s)
		}
	}
	return out
}

func sdNet(steps []sdStep) *opgen.Net {
	return opgen.Run(opgen.Scenario{Run: func(n *opgen.Net) {
		for _, s := range steps {
			switch {
			case s.tick:
				n.Tick()
			case s.sop != nil:
				n.Seed([]opgen.SOp{*s.sop})
			case s.thief:
				n.Thief(s.by, s.ch, s.co, s.p)
			default:
				n.Hon(s.by, s.p)
			}
		}
	}})
}

type sdView struct {
	n   *opgen.Net
	ops []sdStep
	at  uint64
	eid map[int]state.EID
	fid map[int]state.FID
}

func sdNewView(n *opgen.Net, steps []sdStep) *sdView {
	v := &sdView{n: n, ops: sdSigned(steps), at: opgen.At(n.T), eid: map[int]state.EID{}, fid: map[int]state.FID{}}
	for i, s := range n.Ops {
		if !s.Applied() {
			continue
		}
		switch s.K {
		case "grant":
			if e, ok := n.S.EraByRef(op.EraRef{Author: s.Author, Counter: s.Counter}); ok {
				v.eid[i] = e
			}
		case "enroll", "pool", "allow":
			if f, ok := n.S.FactByRef(op.FactRef{Author: s.Author, Counter: s.Counter}); ok {
				v.fid[i] = f
			}
		}
	}
	return v
}

func (v *sdView) eras(keep func(id int) bool) []int {
	var out []int
	for i := range v.n.Ops {
		if _, ok := v.eid[i]; ok && (keep == nil || keep(i)) {
			out = append(out, i)
		}
	}
	return out
}

func (v *sdView) facts(keep func(id int) bool) []int {
	var out []int
	for i := range v.n.Ops {
		if _, ok := v.fid[i]; ok && (keep == nil || keep(i)) {
			out = append(out, i)
		}
	}
	return out
}

func (v *sdView) era(id int) state.Era { return v.n.S.Era(v.eid[id]) }

func (v *sdView) fact(id int) state.Fact { return v.n.S.Fact(v.fid[id]) }

func sdName(st *state.State, k state.KID) string {
	if k == state.NoKey {
		return opgen.Root
	}
	return strings.ToUpper(string(st.Bytes(st.Key(k).Label)))
}

func (v *sdView) subjOf(id int) string { return sdName(v.n.S, v.era(id).Subject) }

func (v *sdView) idOf(e state.EID) int {
	for id, x := range v.eid {
		if x == e {
			return id
		}
	}
	return opgen.NoEra
}

func (v *sdView) alive(id int) bool { return v.n.S.Alive(v.eid[id], v.at) }

func (v *sdView) inWindow(e state.EID) bool {
	st := v.n.S
	return st.Alive(e, v.at) || v.at < addSat(st.Death(e), st.Params().OrphanWindow)
}

func (v *sdView) checkedEra(id int) bool {
	return v.n.S.OwnAlive(v.eid[id], v.at) && v.inWindow(v.eid[id])
}

func (v *sdView) checkedFact(id int) bool {
	return v.fact(id).GoneAt == 0 && v.inWindow(v.fact(id).Basis)
}

func (v *sdView) rootIssued(id int) bool { return v.era(id).Issuer == state.NoEra }

func (v *sdView) caps(id int) []opgen.Cap { return v.ops[id].p.Caps }

func sdHas(cs []opgen.Cap, act, area string) bool {
	return slices.Contains(cs, opgen.Cap{Act: act, Area: area})
}

func sdHasAct(cs []opgen.Cap, act string) bool {
	return slices.ContainsFunc(cs, func(c opgen.Cap) bool { return c.Act == act })
}

func sdSubset(a, b []opgen.Cap) bool {
	for _, c := range a {
		if !slices.Contains(b, c) {
			return false
		}
	}
	return true
}

func (g *sdGen) honestAuthor(name string) bool {
	return name != "U" || g.uKey != "T1"
}

func (v *sdView) usedKey(k string) bool {
	return slices.ContainsFunc(v.n.Ops, func(s opgen.Signed) bool { return s.Co == k })
}

func (g *sdGen) d() int { return []int{2, 3, 4, 6, 8}[g.pick(5)] }

func (g *sdGen) liveEras(v *sdView) []int {
	return v.eras(func(id int) bool { return v.alive(id) && g.honestAuthor(v.subjOf(id)) })
}

func (g *sdGen) admins(v *sdView) []int {
	return v.eras(func(id int) bool {
		return v.alive(id) && v.rootIssued(id) && sdHasAct(v.caps(id), "grant") && g.honestAuthor(v.subjOf(id))
	})
}

func (g *sdGen) entitled(v *sdView, basis state.EID) (string, int) {
	if basis == state.NoEra || g.chance(30) {
		return opgen.Root, opgen.NoEra
	}
	b := v.idOf(basis)
	if iss := v.n.S.Era(basis).Issuer; iss != state.NoEra && g.chance(40) {
		b = v.idOf(iss)
	}
	if b < 0 || !g.honestAuthor(v.subjOf(b)) {
		return opgen.Root, opgen.NoEra
	}
	return v.subjOf(b), b
}

func (g *sdGen) proposeHonest(v *sdView) (sdStep, bool) {
	switch g.weighted(sdHonestKinds) {
	case "grant":
		subj := sdSubjects[g.pick(3)]
		if !g.honestAuthor(subj) {
			return sdStep{}, false
		}
		admins := g.admins(v)
		if len(admins) == 0 || g.chance(45) {
			menu := sdRootMenu()
			return sdStep{by: opgen.Root, p: opgen.PGrant(opgen.NoEra, subj, menu[g.pick(len(menu))], uint32(1+g.pick(3)), g.d())}, true
		}
		e := admins[g.pick(len(admins))]
		by := v.subjOf(e)
		if by == subj {
			return sdStep{}, false
		}
		menu := [][]opgen.Cap{v.caps(e)}
		for _, m := range [][]opgen.Cap{sdENR, sdOWN, sdPOOL} {
			if sdSubset(m, v.caps(e)) {
				menu = append(menu, m)
			}
		}
		lim := uint32(1 + g.pick(int(max(1, v.ops[e].p.Lim))))
		return sdStep{by: by, p: opgen.PGrant(e, subj, menu[g.pick(len(menu))], lim, g.d())}, true
	case "extend":
		x, ok := sdOne(g, v.eras(nil))
		if !ok {
			return sdStep{}, false
		}
		by, era := opgen.Root, opgen.NoEra
		if iss := v.era(x).Issuer; iss != state.NoEra {
			era = v.idOf(iss)
			by = v.subjOf(era)
		}
		if !g.honestAuthor(by) {
			return sdStep{}, false
		}
		p := opgen.PX("extend", era, x)
		p.D = 2 + g.d()
		return sdStep{by: by, p: p}, true
	case "revokeEra":
		x, ok := sdOne(g, v.eras(nil))
		if !ok {
			return sdStep{}, false
		}
		by, era := opgen.Root, opgen.NoEra
		switch g.pick(3) {
		case 1:
			if iss := v.era(x).Issuer; iss != state.NoEra {
				era = v.idOf(iss)
				by = v.subjOf(era)
			}
		case 2:
			by = v.subjOf(x)
		}
		if !g.honestAuthor(by) {
			return sdStep{}, false
		}
		return sdStep{by: by, p: opgen.PX("revokeEra", era, x)}, true
	case "revokeSubj":
		subj := sdSubjects[g.pick(3)]
		by := opgen.Root
		if g.chance(30) {
			by = subj
		}
		if !g.honestAuthor(by) {
			return sdStep{}, false
		}
		p := opgen.PX("revokeSubj", opgen.NoEra, -1)
		p.Subj = subj
		return sdStep{by: by, p: p}, true
	case "enroll", "pool":
		e, ok := sdOne(g, g.liveEras(v))
		if !ok {
			return sdStep{}, false
		}
		by := v.subjOf(e)
		nk := "n1"
		if v.usedKey(nk) {
			nk = "n2"
		}
		if v.usedKey(nk) {
			return sdStep{}, false
		}
		p := opgen.PEnroll(e, "", nk)
		p.Area = sdAreas[g.pick(2)]
		if g.pick(2) == 0 {
			p.K = "pool"
		} else if sdHasAct(v.caps(e), "own") && g.chance(40) {
			p.Subj = by
		}
		return sdStep{by: by, p: p}, true
	case "allow":
		e, ok := sdOne(g, g.liveEras(v))
		if !ok {
			return sdStep{}, false
		}
		by := v.subjOf(e)
		dsts := []string{}
		for _, a := range sdAreas {
			if sdHas(v.caps(e), "rule", a) {
				dsts = append(dsts, a)
			}
		}
		if sdHasAct(v.caps(e), "own") {
			dsts = append(dsts, by)
		}
		dst, ok := sdOne(g, dsts)
		if !ok {
			return sdStep{}, false
		}
		return sdStep{by: by, p: opgen.PAllow(e, sdAreas[g.pick(2)], dst)}, true
	case "retract", "retire":
		holder := g.pick(2) == 1
		f, ok := sdOne(g, v.facts(func(id int) bool {
			return v.fact(id).GoneAt == 0 && (v.n.S.IsHolder(v.fid[id]) == holder)
		}))
		if !ok {
			return sdStep{}, false
		}
		by, era := g.entitled(v, v.fact(f).Basis)
		k := "retract"
		if holder {
			k = "retire"
			if fact := v.fact(f); fact.Kind == state.FactNode && v.n.S.Node(v.fid[f]).Personal && g.chance(40) {
				by, era = sdName(v.n.S, v.n.S.Node(v.fid[f]).Subject), opgen.NoEra
				if !g.honestAuthor(by) {
					return sdStep{}, false
				}
			}
		}
		return sdStep{by: by, p: opgen.PX(k, era, f)}, true
	case "adoptEra":
		x, ok := sdOne(g, v.eras(func(id int) bool { return v.n.S.EraOrphan(v.eid[id], v.at) }))
		if !ok {
			return sdStep{}, false
		}
		e, ok := sdOne(g, g.admins(v))
		if !ok || g.chance(35) {
			return sdStep{by: opgen.Root, p: opgen.PX("adoptEra", opgen.NoEra, x)}, true
		}
		return sdStep{by: v.subjOf(e), p: opgen.PX("adoptEra", e, x)}, true
	case "adoptFact":
		f, ok := sdOne(g, v.facts(func(id int) bool { return v.n.S.FactOrphan(v.fid[id], v.at) }))
		if !ok {
			return sdStep{}, false
		}
		e, ok := sdOne(g, g.liveEras(v))
		if !ok {
			return sdStep{}, false
		}
		return sdStep{by: v.subjOf(e), p: opgen.PX("adoptFact", e, f)}, true
	case "rootKeys":
		if v.n.RootKey() != "r1" {
			return sdStep{}, false
		}
		return sdStep{by: opgen.Root, p: opgen.PK("rootKeys")}, true
	}
	return sdStep{}, false
}

func (g *sdGen) honest(v *sdView) (sdStep, bool) {
	for range 10 {
		s, ok := g.proposeHonest(v)
		if !ok {
			continue
		}
		n := sdNet(append(slices.Clone(g.steps), s))
		if n.Ops[len(n.Ops)-1].Applied() {
			return s, true
		}
	}
	return sdStep{}, false
}

func (g *sdGen) key(subj string) string {
	switch subj {
	case "A":
		return "A1"
	case "B":
		return "B1"
	}
	return g.uKey
}

func (g *sdGen) target(v *sdView, kinds ...string) (int, bool) {
	var all []int
	for i, s := range v.n.Ops {
		if slices.Contains(kinds, s.K) && (s.Applied() || g.chance(30)) {
			all = append(all, i)
		}
	}
	return sdOne(g, all)
}

func (g *sdGen) thief(v *sdView) (sdStep, bool) {
	ids := []string{"A", opgen.Root}
	if g.uKey == "T1" && v.n.SubjectKey("U") == "T1" {
		ids = append(ids, "U")
	}
	by := ids[g.pick(len(ids))]
	s := sdStep{thief: true, by: by, ch: 1}
	if g.chance(8) {
		s.ch = 2
	}
	era := opgen.NoEra
	all := v.eras(nil)
	if by != opgen.Root {
		own := v.eras(func(id int) bool { return v.subjOf(id) == by })
		if e, ok := sdOne(g, own); ok && g.chance(75) {
			era = e
		} else if e, ok := sdOne(g, all); ok && g.chance(70) {
			era = e
		}
	}
	switch k := g.weighted(sdThiefKinds); k {
	case "grant":
		subj := sdSubjects[g.pick(3)]
		var held []string
		for _, x := range sdSubjects {
			if co, ok := g.heldCo(v, x); ok && x != by && co != "" {
				held = append(held, x)
			}
		}
		if x, ok := sdOne(g, held); ok && g.chance(65) {
			subj = x
		}
		if subj == by {
			return sdStep{}, false
		}
		menu := append(sdRootMenu(), sdENR, sdOWN, sdPOOL)
		s.co, _ = g.heldCo(v, subj)
		s.p = opgen.PGrant(era, subj, menu[g.pick(len(menu))], uint32(1+g.pick(3)), g.d())
	case "enroll", "pool":
		s.co = g.nodeKey(v)
		s.p = opgen.PEnroll(era, "", s.co)
		s.p.Area = sdAreas[g.pick(2)]
		if k == "pool" {
			s.p.K = "pool"
		} else if by != opgen.Root && g.chance(25) {
			s.p.Subj = by
		}
	case "allow":
		dsts := append([]string{"t1", "t2"}, sdSubjects...)
		s.p = opgen.PAllow(era, sdAreas[g.pick(2)], dsts[g.pick(len(dsts))])
	case "extend", "revokeEra", "adoptEra":
		x, ok := g.target(v, "grant")
		if !ok {
			return sdStep{}, false
		}
		s.p = opgen.PX(k, era, x)
		s.p.D = 2 + g.d()
	case "retract", "retire", "adoptFact":
		x, ok := g.target(v, "enroll", "pool", "allow")
		if !ok {
			return sdStep{}, false
		}
		s.p = opgen.PX(k, era, x)
	case "revokeSubj":
		s.p = opgen.PX("revokeSubj", opgen.NoEra, -1)
		s.p.Subj = sdSubjects[g.pick(3)]
	case "rootKeys":
		if by != opgen.Root {
			return sdStep{}, false
		}
		s.co = []string{"T1", "n3", "r2"}[g.pick(3)]
		s.p = opgen.PK("rootKeys")
	}
	return s, true
}

func (g *sdGen) heldCo(v *sdView, subj string) (string, bool) {
	if k := v.n.SubjectKey(subj); k != "" {
		return k, sdThiefKeys[k]
	}
	if !v.usedKey("T1") {
		return "T1", true
	}
	return g.key(subj), sdThiefKeys[g.key(subj)]
}

func (g *sdGen) nodeKey(v *sdView) string {
	var free []string
	for _, k := range []string{"n3", "n4"} {
		if !v.usedKey(k) {
			free = append(free, k)
		}
	}
	if k, ok := sdOne(g, free); ok && g.chance(70) {
		return k
	}
	cos := []string{"n3", "n3", "n3", "n4", "n4", "n1", "r1", "A1", "U1"}
	return cos[g.pick(len(cos))]
}

func (g *sdGen) hon(by string, p opgen.P) int {
	id, ok := g.add(sdStep{by: by, p: p})
	if !ok {
		g.broken = true
		return opgen.NoEra
	}
	return id
}

func (g *sdGen) thiefOp(by, co string, p opgen.P, applied bool) int {
	g.steps = append(g.steps, sdStep{thief: true, by: by, ch: 1, co: co, p: p})
	g.n = sdNet(g.steps)
	id := len(g.n.Ops) - 1
	if g.n.Ops[id].Applied() != applied {
		g.broken = true
	}
	return id
}

func (g *sdGen) ticks(k int) {
	for range k {
		g.add(sdStep{tick: true})
	}
}

func (g *sdGen) want(fs ...sdForg) {
	g.planned, g.plan = true, fs
	if g.chance(10) {
		g.plan = nil
	}
}

func sdForced(id int) sdForg { return sdForg{k: "force", a: id} }

func sdPX(k string, era, x, d int) opgen.P {
	p := opgen.PX(k, era, x)
	p.D = d
	return p
}

func sdRevokeSubj(s string) opgen.P {
	p := opgen.PX("revokeSubj", opgen.NoEra, -1)
	p.Subj = s
	return p
}

func sdEnroll(era int, owner, nk, area, k string) opgen.P {
	p := opgen.PEnroll(era, owner, nk)
	p.Area, p.K = area, k
	return p
}

func (g *sdGen) tCaps() {
	t1, t2 := opgen.Admin("t1"), opgen.Admin("t2")
	noPool := opgen.Without(t1, opgen.Cap{Act: "pool", Area: "t1"})
	type combo struct {
		a, b, u []opgen.Cap
		la, lu  uint32
	}
	if g.chance(55) {
		cs := []combo{{a: t1, u: t2, la: 2, lu: 1}, {a: noPool, u: sdPOOL, la: 2, lu: 1}, {a: t1, u: sdENR, la: 1, lu: 2},
			{a: t2, u: sdOWN, la: 2, lu: 2}, {a: t1, u: append(slices.Clone(t1), t2...), la: 2, lu: 1}}
		k := cs[g.pick(len(cs))]
		a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", k.a, k.la, 8+g.pick(3)))
		g.ticks(g.pick(2))
		x := g.thiefOp("A", "T1", opgen.PGrant(a, []string{"U", "B"}[g.pick(2)], k.u, k.lu, 2+g.d()), false)
		g.want(sdForced(x))
		return
	}
	cs := []combo{{a: t1, b: t2, u: t2, la: 2, lu: 1}, {a: noPool, b: t1, u: sdPOOL, la: 2, lu: 1}, {a: t1, b: t1, u: sdENR, la: 1, lu: 2}}
	k := cs[g.pick(len(cs))]
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", k.a, k.la, 10))
	b := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", k.b, 2, 10))
	u := g.hon("B", opgen.PGrant(b, "U", k.u, k.lu, 9))
	g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, b))
	x := g.thiefOp("A", "", opgen.PX("adoptEra", a, u), false)
	g.want(sdForced(x))
}

func (g *sdGen) tSelf() {
	capsA := [][]opgen.Cap{opgen.Admin("t1"), append(opgen.Admin("t1"), opgen.Admin("t2")...)}[g.pick(2)]
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", capsA, 2, 10))
	if g.chance(60) {
		g.ticks(g.pick(2))
		x := g.thiefOp("A", "A1", opgen.PGrant(a, "A", [][]opgen.Cap{sdENR, sdOWN, capsA}[g.pick(3)], uint32(1+g.pick(2)), 2+g.d()), false)
		g.want(sdForced(x))
		return
	}
	b := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 10))
	a2 := g.hon("B", opgen.PGrant(b, "A", sdENR, 1, 9))
	g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, b))
	x := g.thiefOp("A", "", opgen.PX("adoptEra", a, a2), false)
	g.want(sdForced(x))
}

func (g *sdGen) tForeign() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	area := sdAreas[g.pick(2)]
	b := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin(area), 2, 10))
	var x int
	switch g.pick(6) {
	case 5:
		x = g.thiefOp("A", "", sdPX("extend", a, b, 6+g.pick(2)), false)
	case 0:
		x = g.thiefOp("A", "n3", sdEnroll(b, "", "n3", area, "enroll"), false)
	case 1:
		x = g.thiefOp("A", "n4", sdEnroll(b, "", "n4", area, "pool"), false)
	case 2:
		x = g.thiefOp("A", "", opgen.PAllow(b, area, area), false)
	case 3:
		x = g.thiefOp("A", "T1", opgen.PGrant(b, "U", []opgen.Cap{{Act: "enroll", Area: area}}, 1, 2+g.d()), false)
	default:
		u := g.hon("B", opgen.PGrant(b, "U", []opgen.Cap{{Act: "enroll", Area: area}, {Act: "rule", Area: area}}, 1, 3+g.pick(2)))
		x = g.thiefOp("A", "", sdPX("extend", b, u, 6), false)
	}
	g.want(sdForced(x))
}

func (g *sdGen) tExtendDead() {
	d := 2 + g.pick(2)
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, d))
	if g.chance(40) {
		g.hon("A", opgen.PGrant(a, "U", sdENR, 1, d))
	}
	for g.n.T < d {
		g.ticks(1)
	}
	g.ticks(g.pick(2))
	if g.chance(30) {
		y := g.thiefOp("A", "n3", opgen.PEnroll(a, "", "n3"), false)
		x := g.thiefOp(opgen.Root, "", sdPX("extend", opgen.NoEra, a, 4+g.pick(3)), false)
		g.want(sdForced(y), sdForced(x))
		return
	}
	x := g.thiefOp(opgen.Root, "", sdPX("extend", opgen.NoEra, a, 4+g.pick(3)), false)
	g.want(sdForced(x))
}

func (g *sdGen) tLateAdopt() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 12))
	u := g.hon("A", opgen.PGrant(a, "U", sdENR, 2, 12))
	if g.chance(45) {
		n := g.hon("U", opgen.PEnroll(u, "", "n1"))
		g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
		a2 := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 12))
		g.ticks(3 + g.pick(2))
		x := g.thiefOp("A", "", opgen.PX("adoptFact", a2, n), false)
		g.want(sdForced(x))
		return
	}
	if g.chance(60) {
		g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
	} else {
		g.hon(opgen.Root, sdRevokeSubj("A"))
	}
	g.ticks(3 + g.pick(2))
	x := g.thiefOp(opgen.Root, "", opgen.PX("adoptEra", opgen.NoEra, u), false)
	g.want(sdForced(x))
}

func (g *sdGen) tOwnDead() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	u := g.hon("A", opgen.PGrant(a, "U", sdENR, 2, 9))
	g.hon("U", opgen.PEnroll(u, "", "n1"))
	g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
	g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, u))
	x := g.thiefOp(opgen.Root, "", opgen.PX("adoptEra", opgen.NoEra, u), false)
	g.want(sdForced(x))
}

func (g *sdGen) tRevokedSubject() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	u := g.hon("A", opgen.PGrant(a, "U", sdENR, 1, 9))
	g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
	if g.chance(50) {
		a2 := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
		g.hon(opgen.Root, sdRevokeSubj("U"))
		x := g.thiefOp("A", "", opgen.PX("adoptEra", a2, u), false)
		g.want(sdForced(x), sdForg{k: "unclose", a: u})
		return
	}
	g.hon(opgen.Root, sdRevokeSubj("U"))
	x := g.thiefOp(opgen.Root, "", opgen.PX("adoptEra", opgen.NoEra, u), false)
	g.want(sdForced(x), sdForg{k: "unclose", a: u})
}

func (g *sdGen) tIssuerNow() {
	g.uKey = "T1"
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	u := g.thiefOp("A", "T1", opgen.PGrant(a, "U", opgen.Admin("t1"), 2, 9), true)
	x := g.thiefOp("U", "A1", opgen.PGrant(u, "A", [][]opgen.Cap{sdENR, sdOWN, opgen.Admin("t1")}[g.pick(3)], 1, 4+g.d()), false)
	g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
	g.hon(opgen.Root, opgen.PX("adoptEra", opgen.NoEra, u))
	g.want(sdForced(x))
}

func (g *sdGen) tArea() {
	noPool := opgen.Without(opgen.Admin("t1"), opgen.Cap{Act: "pool", Area: "t1"})
	capsA := [][]opgen.Cap{opgen.Admin("t1"), noPool}[g.pick(2)]
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", capsA, 3, 9))
	nk := []string{"n3", "n4"}[g.pick(2)]
	var p opgen.P
	switch g.pick(3) {
	case 0:
		p = sdEnroll(a, "", nk, "t2", "enroll")
	case 1:
		p = sdEnroll(a, "", nk, "t2", "pool")
		if !sdHas(capsA, "pool", "t1") && g.chance(50) {
			p.Area = "t1"
		}
	default:
		g.hon("A", opgen.PGrant(a, "U", [][]opgen.Cap{sdOWN, sdENR}[g.pick(2)], 1, 8))
		p = sdEnroll(a, "U", nk, "t1", "enroll")
	}
	x := g.thiefOp("A", nk, p, false)
	g.want(sdForced(x))
}

func (g *sdGen) tAdoptRight() {
	personal := g.chance(40)
	capsA, capsU, owner := opgen.Admin("t2"), sdENR, ""
	if personal {
		capsA, capsU, owner = opgen.Admin("t1"), sdOWN, "U"
	}
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", capsA, 2, 10))
	b := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 10))
	u := g.hon("B", opgen.PGrant(b, "U", capsU, 1, 9))
	n := g.hon("U", opgen.PEnroll(u, owner, "n1"))
	g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, b))
	x := g.thiefOp("A", "", opgen.PX("adoptFact", a, n), false)
	g.want(sdForced(x))
}

func (g *sdGen) tRevokeRight() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	b := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 10))
	if g.chance(30) {
		g.ticks(g.pick(2))
		x := g.thiefOp("A", "", sdRevokeSubj("B"), false)
		g.want(sdForced(x))
		return
	}
	era := a
	if g.chance(40) {
		era = opgen.NoEra
	}
	g.ticks(g.pick(2))
	x := g.thiefOp("A", "", opgen.PX("revokeEra", era, b), false)
	g.want(sdForced(x))
}

func (g *sdGen) tRevokeDeadAuthor() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	u := g.hon("A", opgen.PGrant(a, "U", sdENR, 2, 9))
	g.hon("U", opgen.PEnroll(u, "", "n1"))
	g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
	x := g.thiefOp("A", "", opgen.PX("revokeEra", a, u), false)
	g.want(sdForced(x))
}

func (g *sdGen) tRevokeUnchecked() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	if g.chance(50) {
		u := g.hon("A", opgen.PGrant(a, "U", sdENR, 1, 9))
		x := g.hon("A", opgen.PX("revokeEra", a, u))
		g.ticks(g.pick(2))
		g.want(sdForced(x))
		return
	}
	g.hon("A", opgen.PGrant(a, "U", sdENR, 1, 9))
	u2 := g.hon("A", opgen.PGrant(a, "U", sdOWN, 1, 9))
	x := g.hon("U", opgen.PX("revokeEra", opgen.NoEra, u2))
	g.want(sdForced(x))
}

func (g *sdGen) tRevokedKey() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 3, 10))
	if g.chance(35) {
		x := g.hon("A", sdEnroll(a, "", "n1", "t1", []string{"enroll", "pool"}[g.pick(2)]))
		rs := g.hon(opgen.Root, sdRevokeSubj("A"))
		g.ticks(g.pick(2))
		g.want(sdForg{k: "time", a: x, b: 1}, sdForg{k: "unclose", a: a}, sdForg{k: "drop", a: rs})
		return
	}
	if g.chance(40) {
		g.hon("A", opgen.PEnroll(a, "", "n1"))
	}
	g.hon(opgen.Root, sdRevokeSubj("A"))
	g.ticks(g.pick(2))
	var x int
	switch g.pick(3) {
	case 0:
		x = g.thiefOp("A", "n3", opgen.PEnroll(a, "", "n3"), false)
	case 1:
		x = g.thiefOp("A", "n4", sdEnroll(a, "", "n4", "t1", "pool"), false)
	default:
		x = g.thiefOp("A", "", opgen.PAllow(a, "t1", "t1"), false)
	}
	g.want(sdForced(x), sdForg{k: "unclose", a: a})
}

func (g *sdGen) tRootCounter() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	u := g.hon("A", opgen.PGrant(a, "U", sdENR, 1, 9))
	g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
	x := g.hon(opgen.Root, opgen.PX("adoptEra", opgen.NoEra, u))
	g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 6))
	g.want(sdForg{k: "time", a: x, b: 1})
}

func (g *sdGen) tMissingEra() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	g.hon("A", opgen.PEnroll(a, "", "n1"))
	ghost := g.thiefOp("A", "A1", opgen.PGrant(a, "A", sdENR, 1, 6), false)
	var x int
	switch g.pick(4) {
	case 0:
		x = g.thiefOp("A", "", opgen.PX("revokeEra", ghost, a), false)
	case 1:
		x = g.thiefOp(opgen.Root, "", opgen.PX("revokeEra", opgen.NoEra, ghost), false)
	case 2:
		x = g.thiefOp(opgen.Root, "", sdPX("extend", opgen.NoEra, ghost, 6), false)
	default:
		x = g.thiefOp(opgen.Root, "", opgen.PX("adoptEra", opgen.NoEra, ghost), false)
	}
	g.want(sdForced(x))
}

func (g *sdGen) tCarry() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	var x int
	switch g.pick(4) {
	case 0:
		x = g.thiefOp("A", "T1", opgen.PGrant(a, "U", opgen.Admin("t2"), 1, 6), false)
	case 1:
		x = g.thiefOp("A", "n3", sdEnroll(a, "", "n3", "t2", "enroll"), false)
	case 2:
		x = g.thiefOp("A", "n3", sdEnroll(a, "", "n3", "t2", "pool"), false)
	default:
		x = g.thiefOp("A", "", opgen.PAllow(a, "t1", "t2"), false)
	}
	g.want(sdForg{k: "carry", a: x})
}

func (g *sdGen) tFactFields() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", append(opgen.Admin("t1"), opgen.Admin("t2")...), 3, 10))
	area, other := "t1", "t2"
	if g.chance(50) {
		area, other = other, area
	}
	switch g.pick(4) {
	case 0:
		g.want(sdForg{k: "farea", a: g.hon("A", sdEnroll(a, "", "n1", area, "enroll"))})
	case 1:
		g.want(sdForg{k: "farea", a: g.hon("A", sdEnroll(a, "", "n1", area, "pool"))})
	case 2:
		g.want(sdForg{k: "farea", a: g.hon("A", opgen.PAllow(a, area, other))})
	default:
		g.want(sdForg{k: "fdst", a: g.hon("A", opgen.PAllow(a, area, other))})
	}
}

func (g *sdGen) tEraSubject() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	b := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t2"), 2, 10))
	if g.chance(50) {
		g.want(sdForg{k: "esubj", a: b, s: "A"})
		return
	}
	u := g.hon("A", opgen.PGrant(a, "U", sdENR, 1, 9))
	g.want(sdForg{k: "esubj", a: u, s: "B"})
}

func (g *sdGen) tRootCosig() {
	g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	g.ticks(g.pick(2))
	x := g.thiefOp(opgen.Root, "r2", opgen.PK("rootKeys"), false)
	g.want(sdForced(x))
}

func (g *sdGen) tInclusion() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 3, 10))
	switch g.pick(3) {
	case 0:
		x := g.hon("A", sdEnroll(a, "", "n1", "t1", []string{"enroll", "pool"}[g.pick(2)]))
		g.want(sdForg{k: "time", a: x, b: -1})
	case 1:
		g.steps = append(g.steps, sdStep{thief: true, by: "A", ch: 2, co: "n3", p: opgen.PEnroll(a, "", "n3")})
		g.n = sdNet(g.steps)
		x := len(g.n.Ops) - 1
		if g.n.Ops[x].Applied() {
			g.broken = true
		}
		g.want(sdForced(x))
	default:
		b := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 10))
		u := g.hon("B", opgen.PGrant(b, "U", sdENR, 1, 9))
		g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, b))
		x := g.hon("A", opgen.PX("adoptEra", a, u))
		g.hon("A", opgen.PGrant(a, "B", sdOWN, 1, 6))
		g.want(sdForg{k: "time", a: x, b: 1})
	}
}

func (g *sdGen) tCosig() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 3, 10))
	var x int
	switch g.pick(3) {
	case 0:
		x = g.thiefOp("A", "n1", opgen.PEnroll(a, "", "n1"), false)
	case 1:
		x = g.thiefOp("A", "n2", sdEnroll(a, "", "n2", "t1", "pool"), false)
	default:
		g.hon("A", opgen.PGrant(a, "U", sdENR, 1, 8))
		x = g.thiefOp("A", "U1", opgen.PGrant(a, "U", sdOWN, 1, 6), false)
	}
	g.want(sdForced(x))
}

func (g *sdGen) tAdoptChain() {
	death := g.pick(3)
	term := 12
	if death == 2 {
		term = 4
	}
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, term))
	u := g.hon("A", opgen.PGrant(a, "U", sdENR, 1, 12))
	n := g.hon("U", opgen.PEnroll(u, "", "n1"))
	switch death {
	case 0:
		g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
	case 1:
		g.hon(opgen.Root, sdRevokeSubj("A"))
	default:
		for g.n.T < term {
			g.ticks(1)
		}
	}
	b := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 12))
	if g.chance(50) {
		g.hon("B", opgen.PX("adoptFact", b, n))
	} else {
		g.hon("B", opgen.PX("adoptEra", b, u))
	}
	g.planned = true
	switch {
	case death == 2 || g.chance(30):
	case g.chance(40):
		g.plan = []sdForg{{k: []string{"term", "caps", "lim"}[g.pick(3)], a: a}}
	case death == 1 && g.chance(50):
		g.plan = []sdForg{{k: "unrevoke", s: "A"}}
	default:
		g.plan = []sdForg{{k: "unclose", a: a}}
	}
}

func (g *sdGen) carriedRevoke() int {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 3, 10))
	u := g.hon("A", opgen.PGrant(a, "U", sdENR, 1, 9))
	g.hon("U", opgen.PEnroll(u, "", "n1"))
	if g.chance(40) {
		x := g.hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
		g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 10))
		return x
	}
	x := g.hon("A", opgen.PX("revokeEra", a, u))
	switch g.pick(3) {
	case 0:
		g.hon("A", opgen.PEnroll(a, "", "n2"))
	case 1:
		g.hon("A", opgen.PAllow(a, "t1", "t1"))
	default:
		g.hon("A", opgen.PGrant(a, "B", sdOWN, 1, 6))
	}
	return x
}

func (g *sdGen) tRevokeReorder() {
	g.want(sdForg{k: "time", a: g.carriedRevoke(), b: 1})
}

func (g *sdGen) tRevokeTwice() {
	g.want(sdForg{k: "force", a: g.carriedRevoke(), b: g.pick(2)})
}

func (g *sdGen) tRevokeSubjEra() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 8+g.pick(3)))
	g.hon("A", sdEnroll(a, "", "n1", "t1", []string{"enroll", "pool"}[g.pick(2)]))
	g.ticks(g.pick(2))
	p := sdRevokeSubj("A")
	p.Era = a
	g.want(sdForced(g.thiefOp("A", "", p, false)))
}

func (g *sdGen) tGhostEra() {
	a := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	u := g.hon("A", opgen.PGrant(a, "U", sdENR, 1, 8))
	g.hon("A", opgen.PX("revokeEra", a, u))
	g.ticks(3 + g.pick(2))
	g.want(sdForced(g.thiefOp("A", "", sdPX("extend", len(g.n.Ops), u, 3+g.pick(3)), false)))
}

func (g *sdGen) tShortExtend() {
	term := 8 + g.pick(3)
	x := g.hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, term))
	by, era := opgen.Root, opgen.NoEra
	if g.chance(50) {
		by, era = "A", x
		x = g.hon("A", opgen.PGrant(x, "U", sdENR, 1, term))
	}
	g.ticks(g.pick(2))
	g.want(sdForced(g.thiefOp(by, "", sdPX("extend", era, x, 2+g.pick(2)), false)))
}

func (g *sdGen) seeded(id int) bool {
	ops := sdSigned(g.steps)
	return id < len(ops) && ops[id].sop != nil
}

func (g *sdGen) add(s sdStep) (int, bool) {
	n := sdNet(append(slices.Clone(g.steps), s))
	if !s.tick && !n.Ops[len(n.Ops)-1].Applied() {
		return 0, false
	}
	g.steps, g.n = append(g.steps, s), n
	return len(n.Ops) - 1, true
}

func (g *sdGen) seed() {
	seeds := [][]opgen.SOp{opgen.SeedNet, opgen.SeedAdopt, opgen.SeedAdopt2, opgen.SeedFiat, opgen.SeedFiatChain, opgen.SeedCreate,
		opgen.SeedMid, opgen.SeedWide, opgen.SeedPool}
	sd := seeds[g.pick(len(seeds))]
	k := len(sd)
	if g.chance(40) {
		k = max(2, k-1-g.pick(2))
	}
	for _, o := range sd {
		if o.K == "grant" && o.Subj == "U" && o.Co == "T1" {
			g.uKey = "T1"
		}
	}
	for i := range k {
		o := sd[i]
		g.steps = append(g.steps, sdStep{sop: &o, by: o.By, p: opgen.P{K: o.K, Era: o.Era, X: o.X, Subj: o.Subj, Caps: o.Caps, Lim: o.Lim,
			Area: o.Area, Dst: o.Dst}})
	}
	g.n = sdNet(g.steps)
}

func (g *sdGen) orphanPrelude() {
	a, ok := g.add(sdStep{by: opgen.Root, p: opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, []int{3, 6, 10}[g.pick(3)])})
	if !ok {
		return
	}
	if g.chance(60) {
		g.add(sdStep{by: opgen.Root, p: opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, []int{6, 10}[g.pick(2)])})
	}
	menu := [][]opgen.Cap{sdENR, sdOWN, sdPOOL}
	u, ok := g.add(sdStep{by: "A", p: opgen.PGrant(a, "U", menu[g.pick(3)], uint32(1+g.pick(2)), []int{5, 8}[g.pick(2)])})
	if ok && g.chance(50) {
		v := sdNewView(g.n, g.steps)
		for range 4 {
			if s, ok := g.proposeHonest(v); ok && s.by == "U" && s.p.Era == u {
				if _, ok := g.add(s); ok {
					break
				}
			}
		}
	}
	switch g.pick(4) {
	case 0, 1:
		g.add(sdStep{by: opgen.Root, p: opgen.PX("revokeEra", opgen.NoEra, a)})
	case 2:
		p := opgen.PX("revokeSubj", opgen.NoEra, -1)
		p.Subj = "A"
		g.add(sdStep{by: opgen.Root, p: p})
	default:
		for g.n.S.Alive(sdNewView(g.n, g.steps).eid[a], opgen.At(g.n.T)) && g.n.T < sdMaxT-2 {
			g.add(sdStep{tick: true})
		}
	}
}

func (g *sdGen) scripted() {
	hon := func(by string, p opgen.P) int {
		id, ok := g.add(sdStep{by: by, p: p})
		if !ok {
			return opgen.NoEra
		}
		return id
	}
	thief := func(by, co string, p opgen.P) int {
		g.steps = append(g.steps, sdStep{thief: true, by: by, ch: 1, co: co, p: p})
		g.n = sdNet(g.steps)
		return len(g.n.Ops) - 1
	}
	tick := func() { g.add(sdStep{tick: true}) }
	admin := opgen.Admin("t1")
	switch g.pick(5) {
	case 0:
		a := hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 1, 8))
		n1 := hon("A", opgen.PEnroll(a, "", "n1"))
		hon("A", opgen.PX("retire", a, n1))
		hon("A", opgen.PEnroll(a, "", "n2"))
	case 1:
		a := hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 8))
		u := hon("A", opgen.PGrant(a, "U", sdOWN, 2, 6))
		hon("A", opgen.PEnroll(a, "", "n1"))
		hon("U", opgen.PEnroll(u, "U", "n2"))
		thief("A", "", opgen.PAllow(a, "t1", "U"))
	case 2:
		a := hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
		b := hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
		u := hon("A", opgen.PGrant(a, "U", sdENR, 1, 3+g.pick(3)))
		hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
		tick()
		p := opgen.PX("extend", a, u)
		p.D = 4
		thief("A", "", p)
		if g.chance(60) {
			hon("B", opgen.PX("adoptEra", b, u))
		}
	case 3:
		g.uKey = "T1"
		a := hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
		b := hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
		u := thief("A", "T1", opgen.PGrant(a, "U", sdENR, 1, 8))
		hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, a))
		tick()
		thief("U", "n3", opgen.PEnroll(u, "", "n3"))
		hon("B", opgen.PX("adoptEra", b, u))
	default:
		a := hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", append(opgen.Admin("t1"), opgen.Admin("t2")...), 3, 6+g.pick(3)))
		p := opgen.PEnroll(a, "", "n1")
		p.K = "pool"
		hon("A", p)
		n2 := opgen.PEnroll(a, "", "n2")
		n2.Area = "t2"
		hon("A", n2)
		hon("A", opgen.PAllow(a, "t1", "t2"))
	}
}

func (g *sdGen) history() {
	g.uKey = "U1"
	g.n = sdNet(nil)
	if g.chance(45) {
		t := sdTemplates[g.pick(len(sdTemplates))]
		g.kind = t.name
		t.run(g)
		return
	}
	g.kind = "random"
	switch r := g.pick(100); {
	case r < 30:
		g.seed()
	case r < 50:
		g.orphanPrelude()
	case r < 70:
		g.scripted()
	case r < 80:
		g.uKey = "T1"
	}
	target := min(sdMaxOps, len(g.n.Ops)+1+g.pick(4))
	for len(g.n.Ops) < target && g.n.T < sdMaxT {
		v := sdNewView(g.n, g.steps)
		var s sdStep
		ok := false
		switch r := g.pick(100); {
		case r < 12:
			s, ok = sdStep{tick: true}, true
		case r < 40:
			s, ok = g.thief(v)
		default:
			s, ok = g.honest(v)
		}
		if !ok {
			s = sdStep{tick: true}
		}
		g.steps = append(g.steps, s)
		g.n = sdNet(g.steps)
		if g.n.SubjectKey("U") == "T1" {
			g.uKey = "T1"
		}
	}
}

func sdRootMenu() [][]opgen.Cap {
	return [][]opgen.Cap{opgen.Admin("t1"), opgen.Admin("t2"), append(opgen.Admin("t1"), opgen.Admin("t2")...),
		opgen.Without(opgen.Admin("t1"), opgen.Cap{Act: "pool", Area: "t1"})}
}

func sdModelOps(n *opgen.Net, steps []sdStep) []sdOp {
	signed := sdSigned(steps)
	out := make([]sdOp, len(n.Ops))
	for i, s := range n.Ops {
		st := signed[i]
		o := sdOp{id: i, k: s.K, by: s.By, era: st.p.Era, key: s.Key, co: s.Co, ch: 1, tm: s.Time, x: -1, thief: st.thief,
			applied: s.Applied(), author: s.Author, counter: s.Counter, tx: s.Tx}
		if st.thief && st.ch >= 1 && st.ch <= 3 {
			o.ch = st.ch
		}
		term := s.Time + st.p.D
		if st.sop != nil {
			term = st.sop.Term
		}
		switch s.K {
		case "grant":
			o.subj, o.caps, o.lim, o.term = st.p.Subj, st.p.Caps, st.p.Lim, term
		case "extend":
			o.x, o.term = st.p.X, term
		case "revokeEra", "retract", "retire", "adoptEra", "adoptFact":
			o.x = st.p.X
		case "revokeSubj":
			o.subj = st.p.Subj
		case "enroll":
			o.subj, o.area = st.p.Subj, st.p.Area
		case "pool":
			o.area = st.p.Area
		case "allow":
			o.area, o.dst = st.p.Area, st.p.Dst
		}
		o.signers = []string{s.Key}
		if s.Co != "" && (!st.thief || sdThiefKeys[s.Co]) {
			o.signers = append(o.signers, s.Co)
		}
		out[i] = o
	}
	return out
}

func sdRevoke(k string) bool { return k == "revokeEra" || k == "revokeSubj" }

func sdCls(k string) int {
	switch k {
	case "adoptEra", "adoptFact":
		return 2
	case "revokeEra", "revokeSubj", "retract", "retire", "rootKeys", "anchorSet", "regen":
		return 1
	}
	return 0
}

func sdCapsLit(cs []opgen.Cap) string {
	if len(cs) == 0 {
		return "Set()"
	}
	parts := make([]string, len(cs))
	for i, c := range cs {
		parts[i] = fmt.Sprintf("(%q, %q)", c.Act, c.Area)
	}
	return "Set(" + strings.Join(parts, ", ") + ")"
}

func (o *sdOp) lit() string {
	return fmt.Sprintf("mop(%d, %q, %q, %d, %q, %q, %d, %d, %d, %q, %s, %d, %d, %q, %q)", o.id, o.k, o.by, o.era, o.key, o.co, o.ch, o.tm,
		o.x, o.subj, sdCapsLit(o.caps), o.lim, o.term, o.area, o.dst)
}

func (f sdForg) lit() string {
	if f.k == "" {
		return "NOF"
	}
	return fmt.Sprintf("fg(%q, %d, %d, %q)", f.k, f.a, f.b, f.s)
}

type sdCase struct {
	t        testing.TB
	g        *sdGen
	p        Params
	n        *opgen.Net
	ops      []sdOp
	now      int
	doc      []byte
	built    []sdEntry
	forgs    []sdForg
	q        bool
	st       *state.State
	list     []sdEntry
	refs     map[int]sdRef
	caps     map[int][]opgen.Cap
	forced   map[int]bool
	carried  map[int]bool
	resigned map[int]bool
	txs      map[int][]byte
	ctrs     map[int]uint64
	fake     *sdOp
	verdict  error
	summary  string
	origin   int
}

func (c *sdCase) fatalf(format string, args ...any) {
	c.t.Helper()
	c.t.Fatalf(format, args...)
}

func (c *sdCase) kind(id int) string {
	if id == sdFake {
		return c.fake.k
	}
	return c.ops[id].k
}

func (c *sdCase) okey(e sdEntry) int { return e.tau*64 + sdCls(c.kind(e.id))*16 + e.id }

func (c *sdCase) insert(e sdEntry) {
	at := len(c.list)
	for at > 0 && c.okey(c.list[at-1]) > c.okey(e) {
		at--
	}
	c.list = slices.Insert(c.list, at, e)
}

func (c *sdCase) sorted(es []sdEntry) []sdEntry {
	out := slices.Clone(es)
	slices.SortStableFunc(out, func(a, b sdEntry) int { return c.okey(a) - c.okey(b) })
	return out
}

func (c *sdCase) txOf(id int) []byte {
	if tx, ok := c.txs[id]; ok {
		return tx
	}
	return c.ops[id].tx
}

func (c *sdCase) counterOf(id int) uint64 {
	if v, ok := c.ctrs[id]; ok {
		return v
	}
	return c.ops[id].counter
}

func sdTau(t uint64) int { return int((t - opgen.Start) / opgen.Unit) }

func (c *sdCase) build(st *state.State, src []sdEntry) ([]sdEntry, error) {
	var source sliceSource
	byTx := map[string]int{}
	for i, e := range src {
		tx := c.txOf(e.id)
		source = append(source, Entry{Height: uint64(i + 1), Time: opgen.At(e.tau), Tx: tx})
		byTx[string(tx)] = e.id
	}
	in := &Input{State: st, Height: uint64(len(src) + 1), Time: opgen.At(c.now), AnchorsPrev: stateAnchors(c.t, st), Genesis: c.doc,
		Source: source}
	f, err := Build(in, &c.p)
	if err != nil {
		return nil, err
	}
	var out []sdEntry
	add := func(e Entry) {
		id, ok := byTx[string(e.Tx)]
		if !ok {
			c.fatalf("a carried operation is not in the source")
		}
		out = append(out, sdEntry{id: id, tau: sdTau(e.Time)})
	}
	for _, e := range f.Control.Ops {
		add(e)
	}
	var r PageReader
	r.Reset(&c.p, f.Manifest.Bounds())
	for _, page := range f.Pages() {
		if err := r.Open(page); err != nil {
			c.fatalf("page: %v", err)
		}
		for e, ok := r.Next(); ok; e, ok = r.Next() {
			add(e)
		}
	}
	if r.Err() != nil {
		c.fatalf("page: %v", r.Err())
	}
	return c.sorted(out), nil
}

func (c *sdCase) honest() {
	in := netBuildInput(c.t, c.n)
	f, err := Build(in, &c.p)
	if err != nil {
		c.fatalf("honest build: %v", err)
	}
	tr := trustOf(&f, in.Genesis)
	if _, err := Verify(f.Append(nil), &tr, &c.p); err != nil {
		c.fatalf("the honest snapshot is refused: %v", err)
	}
	var src []sdEntry
	for i, o := range c.ops {
		if o.applied {
			src = append(src, sdEntry{id: i, tau: o.tm})
		}
	}
	if c.built, err = c.build(c.n.S, c.sorted(src)); err != nil {
		c.fatalf("honest build by position: %v", err)
	}
	ids := make([]int, len(c.built))
	for i, e := range c.built {
		ids[i] = e.id
	}
	slices.Sort(ids)
	if got := carriedIDs(c.t, c.n, &f, &c.p); !slices.Equal(got, ids) {
		c.fatalf("carried %v at block heights, %v by position", got, ids)
	}
}

func sdOptKID(dst []byte, k state.KID) []byte {
	if k == state.NoKey {
		return codec.AppendNull(dst)
	}
	return codec.AppendUint(dst, uint64(k))
}

func sdOptTime(dst []byte, t uint64) []byte {
	if t == 0 {
		return codec.AppendNull(dst)
	}
	return codec.AppendUint(dst, t)
}

func sdEraRec(e state.Era, caps []byte) []byte {
	dst := codec.AppendArray(nil, 11)
	dst = sdOptKID(dst, e.RefAuthor)
	dst = codec.AppendUint(dst, e.RefCounter)
	dst = codec.AppendUint(dst, uint64(e.Subject))
	if e.Issuer == state.NoEra {
		dst = codec.AppendNull(dst)
	} else {
		dst = codec.AppendUint(dst, uint64(e.Issuer))
	}
	dst = sdOptKID(dst, e.Author)
	dst = append(dst, caps...)
	dst = codec.AppendUint(dst, uint64(e.NodeLimit))
	dst = codec.AppendUint(dst, uint64(e.DeviceLimit))
	dst = codec.AppendUint(dst, uint64(e.FactLimit))
	dst = codec.AppendUint(dst, e.Term)
	return sdOptTime(dst, e.ClosedAt)
}

func sdKeyRec(st *state.State, k state.Key, raw []byte) []byte {
	dst := codec.AppendArray(nil, 10)
	dst = codec.AppendUint(dst, uint64(k.Alg))
	dst = codec.AppendBytes(dst, raw)
	dst = codec.AppendUint(dst, uint64(k.Role))
	dst = codec.AppendUint(dst, uint64(k.Owner))
	dst = codec.AppendUint(dst, k.Counter)
	dst = codec.AppendUint(dst, uint64(k.Day))
	dst = codec.AppendUint(dst, uint64(k.DayCount))
	dst = codec.AppendBool(dst, k.Dead)
	if label := st.Bytes(k.Label); len(label) == 0 {
		dst = codec.AppendNull(dst)
	} else {
		dst = codec.AppendLabel(dst, label)
	}
	return sdOptTime(dst, k.RevokedAt)
}

func sdFactRec(rec []byte, gone uint64) ([]byte, error) {
	d := codec.NewDecoder(rec)
	if err := d.ArrayOf(8); err != nil {
		return nil, err
	}
	var head [6]uint64
	for i := range head {
		v, err := d.Uint()
		if err != nil {
			return nil, err
		}
		head[i] = v
	}
	if !d.Null() {
		if _, err := d.Uint(); err != nil {
			return nil, err
		}
	}
	dst := codec.AppendArray(nil, 8)
	for _, v := range head {
		dst = codec.AppendUint(dst, v)
	}
	dst = sdOptTime(dst, gone)
	return append(dst, rec[d.Offset():]...), nil
}

type sdRecKey struct {
	sec state.Section
	id  uint32
}

func sdReload(st *state.State, edits map[sdRecKey][]byte) (*state.State, error) {
	l := state.NewLoader()
	counts := [state.Sections]int{1, st.Keys(), st.Eras(), st.Facts()}
	for sec := range state.Sections {
		for id := range counts[sec] {
			rec := st.AppendRecord(nil, sec, uint32(id))
			if e, ok := edits[sdRecKey{sec, uint32(id)}]; ok {
				rec = e
			}
			d := codec.NewDecoder(rec)
			if err := l.Add(sec, &d); err != nil {
				return nil, err
			}
			if err := d.Done(); err != nil {
				return nil, err
			}
		}
	}
	return l.Finish()
}

func (c *sdCase) reload(edits map[sdRecKey][]byte) string {
	st, err := sdReload(c.st, edits)
	if err != nil {
		return "reload"
	}
	c.st = st
	return ""
}

func (c *sdCase) editEra(e state.EID, edit func(era *state.Era, caps *[]byte)) string {
	era, caps := c.st.Era(e), c.st.EraCaps(e)
	if string(sdEraRec(era, caps)) != string(c.st.AppendRecord(nil, state.SectionEras, uint32(e))) {
		c.fatalf("era record layout")
	}
	caps = slices.Clone(caps)
	edit(&era, &caps)
	return c.reload(map[sdRecKey][]byte{{state.SectionEras, uint32(e)}: sdEraRec(era, caps)})
}

func (c *sdCase) keyRec(k state.KID, edit func(key *state.Key, raw *[]byte)) []byte {
	key := c.st.Key(k)
	raw := slices.Clone(key.Raw())
	if string(sdKeyRec(c.st, key, raw)) != string(c.st.AppendRecord(nil, state.SectionKeys, uint32(k))) {
		c.fatalf("key record layout")
	}
	edit(&key, &raw)
	return sdKeyRec(c.st, key, raw)
}

func (c *sdCase) factGone(f state.FID, gone uint64) []byte {
	rec := c.st.AppendRecord(nil, state.SectionFacts, uint32(f))
	same, err := sdFactRec(rec, c.st.Fact(f).GoneAt)
	if err != nil || string(same) != string(rec) {
		c.fatalf("fact record layout")
	}
	out, _ := sdFactRec(rec, gone)
	return out
}

func (c *sdCase) eraOf(id int) (state.EID, bool) {
	r, ok := c.refs[id]
	if !ok {
		return state.NoEra, false
	}
	for i := range c.st.Eras() {
		e := c.st.Era(state.EID(i))
		if e.RefAuthor == r.kid && e.RefCounter == r.counter {
			return state.EID(i), true
		}
	}
	return state.NoEra, false
}

func (c *sdCase) factOf(id int) (state.FID, bool) {
	r, ok := c.refs[id]
	if !ok {
		return state.NoFact, false
	}
	for i := range c.st.Facts() {
		f := c.st.Fact(state.FID(i))
		if f.RefAuthor == r.kid && f.RefCounter == r.counter && f.RefIndex == 0 {
			return state.FID(i), true
		}
	}
	return state.NoFact, false
}

func (c *sdCase) subject(name string) (state.KID, bool) {
	for i := range c.st.Keys() {
		k := state.KID(i)
		if c.st.Key(k).Role == state.RoleSubject && sdName(c.st, k) == name {
			return k, true
		}
	}
	return state.NoKey, false
}

func (c *sdCase) kid(id op.KeyID) (state.KID, bool) {
	if k, ok := c.n.S.KeyByID(id); ok {
		return k, true
	}
	return c.st.KeyByID(id)
}

func (c *sdCase) kidOf(author op.KeyID) (state.KID, bool) {
	if author.IsRoot() {
		return state.NoKey, true
	}
	return c.kid(author)
}

func (c *sdCase) effect(tx []byte, tm uint64) string {
	e := decodeTx(c.t, tx)
	o := &e.Op
	st := c.st
	author, subject, era := state.NoKey, state.NoKey, state.NoEra
	if !o.Author.IsRoot() {
		k, ok := c.kid(o.Author)
		if !ok {
			return "dangling"
		}
		author = k
		if st.Key(k).Role == state.RoleSubject {
			subject = k
		}
	}
	if o.HasEra {
		x, ok := st.EraByRef(o.Era)
		if !ok && !sdEraFree(o.Kind) {
			return "dangling"
		}
		era = x
	}
	base := state.Fact{RefAuthor: author, RefCounter: o.Counter, Basis: era, Author: subject}
	b := &o.Body
	var edits map[sdRecKey][]byte
	gone := func(f state.FID, holder bool) {
		switch {
		case st.Fact(f).GoneAt != 0:
			edits = map[sdRecKey][]byte{{state.SectionFacts, uint32(f)}: c.factGone(f, tm)}
		case holder && st.IsHolder(f):
			st.Retire(f, tm)
		default:
			st.Retract(f, tm)
		}
	}
	switch o.Kind {
	case op.KindGrant:
		g := &b.Grant
		s, known := c.kid(g.Subject.ID())
		if !known {
			s = st.AddSubject(g.Subject, g.Label)
		}
		st.AddEra(state.Era{RefAuthor: author, RefCounter: o.Counter, Subject: s, Issuer: era, Author: subject, NodeLimit: g.NodeLimit,
			DeviceLimit: g.DeviceLimit, FactLimit: g.FactLimit, Term: g.Term}, g.Caps.Bytes())
	case op.KindExtend:
		if x, ok := st.EraByRef(b.Extend.Era); ok && b.Extend.Term > st.Era(x).Term {
			st.ExtendEra(x, b.Extend.Term)
		}
	case op.KindRevokeEra:
		if x, ok := st.EraByRef(b.RevokeEra.Era); ok {
			st.CloseEra(x, tm)
		}
	case op.KindRevokeSubject:
		if k, ok := c.kid(b.RevokeSubject.Subject); ok {
			st.RevokeSubject(k, tm)
			for i := range st.Eras() {
				x := st.Era(state.EID(i))
				if x.Subject == k && x.ClosedAt > tm && tm < x.Term {
					st.CloseEra(state.EID(i), tm)
				}
			}
		}
	case op.KindEnroll:
		if era == state.NoEra {
			return "dangling"
		}
		en := &b.Enroll
		spec := state.NodeSpec{Key: en.Node, KeyID: en.Node.ID(), WireGuard: en.WireGuard, WireGuardID: op.WireGuardID(&en.WireGuard),
			Name: en.Name, HasIPv4: en.HasIPv4, IPv4: en.IPv4}
		if en.Owner.Personal {
			k, ok := c.kid(en.Owner.Subject)
			if !ok {
				return "dangling"
			}
			spec.Personal, spec.Subject = true, k
		} else {
			spec.Area = en.Owner.Area
		}
		st.RegisterFacts(author, o.Counter, st.AddNode(base, &spec), 1)
	case op.KindPool:
		if era == state.NoEra {
			return "dangling"
		}
		st.RegisterFacts(author, o.Counter, st.AddPool(base, &b.Pool), 1)
	case op.KindAssert:
		if era == state.NoEra {
			return "dangling"
		}
		f := &b.Assert.Fact
		rules := authz.New(st)
		st.RegisterFacts(author, o.Counter, st.AddAllow(base, f, rules.SubjectOf(f.Source), rules.SubjectOf(f.Destination)), 1)
	case op.KindAdopt:
		for r := b.Adopt.Eras.Cursor(); r.Next(); {
			if x, ok := st.EraByRef(r.EraRef()); ok {
				st.AdoptEra(x, era, subject)
			}
		}
		for r := b.Adopt.Facts.Cursor(); r.Next(); {
			if f, ok := st.FactByRef(r.FactRef()); ok {
				if era == state.NoEra {
					return "dangling"
				}
				st.AdoptFact(f, era, subject)
			}
		}
	case op.KindRetire:
		if f, ok := st.FactByRef(b.Retire.Node); ok {
			gone(f, true)
		}
	case op.KindRetract:
		for r := b.Retract.Facts.Cursor(); r.Next(); {
			if f, ok := st.FactByRef(r.FactRef()); ok {
				gone(f, false)
			}
		}
	case op.KindRootKeys:
		st.SetRootKeys(&b.RootKeys.Keys, b.RootKeys.Threshold)
	default:
		c.fatalf("effect: kind %d", o.Kind)
	}
	if c.q && !o.Kind.IsRevoke() {
		st.Touch(author, max(st.LastCounter(author), o.Counter), tm, false)
	}
	st.Commit()
	if edits != nil {
		return c.reload(edits)
	}
	return ""
}

func sdEraFree(k op.Kind) bool {
	return k == op.KindRevokeEra || k == op.KindRevokeSubject || k == op.KindExtend
}

func (c *sdCase) resign(o *sdOp, counter uint64) []byte {
	e := decodeTx(c.t, o.tx)
	x := e.Op
	x.Counter = counter
	msg := op.AppendSigned(nil, &x)
	held := func(k string) *sig.Signature {
		name := o.key
		if k != "" && slices.Contains(o.signers, k) {
			name = k
		}
		s := c.n.Keys.Get(name).Sign(msg)
		return &s
	}
	var root []op.RootSig
	var sigs []*sig.Signature
	if x.Author.IsRoot() {
		root = []op.RootSig{{Index: 0, Sig: held(o.key)}}
	} else {
		sigs = append(sigs, held(o.key))
	}
	for len(sigs) < x.Roles() {
		sigs = append(sigs, held(o.co))
	}
	return op.AppendEnvelope(nil, &x, root, sigs)
}

func (c *sdCase) fit(a int) string {
	o := &c.ops[a]
	before, after := uint64(0), uint64(math.MaxUint64)
	note := func(id int, author op.KeyID, ctr uint64) {
		if author != o.author || ctr == 0 {
			return
		}
		if id < a {
			before = max(before, ctr)
		} else if id > a {
			after = min(after, ctr)
		}
	}
	for j := range c.ops {
		if j != a && (c.ops[j].applied || c.forced[j]) && !sdRevoke(c.ops[j].k) {
			note(j, c.ops[j].author, c.counterOf(j))
		}
	}
	if c.fake != nil {
		note(sdFake, c.fake.author, c.fake.counter)
	}
	if before < o.counter && o.counter < after {
		return ""
	}
	if before+1 >= after {
		return "counter"
	}
	c.resigned[a] = true
	c.ctrs[a] = before + 1
	c.txs[a] = c.resign(o, before+1)
	return ""
}

func (c *sdCase) force(a, shift int) string {
	o := &c.ops[a]
	tau := min(o.tm+shift, c.now)
	if !sdRevoke(o.k) {
		if why := c.fit(a); why != "" {
			return why
		}
	}
	kid, ok := c.kidOf(o.author)
	if !ok {
		return "dangling"
	}
	if why := c.effect(c.txOf(a), opgen.At(tau)); why != "" {
		return why
	}
	c.forced[a] = true
	switch o.k {
	case "grant", "enroll", "pool", "allow":
		c.refs[a] = sdRef{kid: kid, counter: c.counterOf(a)}
		if o.k == "grant" {
			c.caps[a] = o.caps
		}
	}
	if o.k != "retract" && o.k != "retire" {
		c.insert(sdEntry{id: a, tau: tau})
	}
	return ""
}

func (c *sdCase) carry(a, shift int) string {
	o := &c.ops[a]
	tau := min(o.tm+shift, c.now)
	if !sdRevoke(o.k) {
		if why := c.fit(a); why != "" {
			return why
		}
		if kid, ok := c.kidOf(o.author); ok && c.q {
			c.st.Touch(kid, max(c.st.LastCounter(kid), c.counterOf(a)), opgen.At(tau), false)
			c.st.Commit()
		}
	}
	c.forced[a], c.carried[a] = true, true
	if o.k != "retract" && o.k != "retire" {
		c.insert(sdEntry{id: a, tau: tau})
	}
	return ""
}

func sdPathSpan(d *codec.Decoder) (int, int, bool) {
	lo := d.Offset()
	n, err := d.Array()
	if err != nil {
		return 0, 0, false
	}
	for range n {
		if _, err := d.Label(); err != nil {
			return 0, 0, false
		}
	}
	return lo, d.Offset(), true
}

func sdPathTag(d *codec.Decoder) bool {
	if d.ArrayOf(2) != nil {
		return false
	}
	k, err := d.Uint()
	return err == nil && k == 0
}

func sdAreaSpan(rec []byte, dst bool) (int, int, bool) {
	d := codec.NewDecoder(rec)
	if d.ArrayOf(8) != nil {
		return 0, 0, false
	}
	kind, err := d.Uint()
	if err != nil {
		return 0, 0, false
	}
	for range 5 {
		if _, err := d.Uint(); err != nil {
			return 0, 0, false
		}
	}
	if !d.Null() {
		if _, err := d.Uint(); err != nil {
			return 0, 0, false
		}
	}
	switch state.FactKind(kind) {
	case state.FactNode:
		if dst || d.ArrayOf(5) != nil {
			return 0, 0, false
		}
		for range 2 {
			if _, err := d.Uint(); err != nil {
				return 0, 0, false
			}
		}
		if d.ArrayOf(2) != nil {
			return 0, 0, false
		}
		if flag, err := d.Uint(); err != nil || flag != 1 {
			return 0, 0, false
		}
		return sdPathSpan(&d)
	case state.FactPool:
		if dst || d.ArrayOf(3) != nil {
			return 0, 0, false
		}
		if _, err := d.Uint(); err != nil {
			return 0, 0, false
		}
		return sdPathSpan(&d)
	case state.FactAllow:
		if d.ArrayOf(4) != nil {
			return 0, 0, false
		}
		path := sdPathTag(&d)
		if !dst {
			if !path {
				return 0, 0, false
			}
			return sdPathSpan(&d)
		}
		if path {
			if _, _, ok := sdPathSpan(&d); !ok {
				return 0, 0, false
			}
		} else if _, err := d.Uint(); err != nil {
			return 0, 0, false
		}
		if !sdPathTag(&d) {
			return 0, 0, false
		}
		return sdPathSpan(&d)
	}
	return 0, 0, false
}

func sdArea(p op.Path) string {
	l := p.Labels()
	if b, ok := l.Next(); ok {
		return string(b)
	}
	return ""
}

func (c *sdCase) flipArea(f state.FID, dst bool) string {
	rec := c.st.AppendRecord(nil, state.SectionFacts, uint32(f))
	lo, hi, ok := sdAreaSpan(rec, dst)
	if !ok {
		return ""
	}
	p, err := op.ParsePath(rec[lo:hi])
	if err != nil {
		c.fatalf("fact record path: %v", err)
	}
	to := map[string]string{"t1": "t2", "t2": "t1"}[sdArea(p)]
	if to == "" {
		return ""
	}
	out := append(append(slices.Clone(rec[:lo]), opgen.Path(to).Bytes()...), rec[hi:]...)
	return c.reload(map[sdRecKey][]byte{{state.SectionFacts, uint32(f)}: out})
}

func (c *sdCase) fakeOp(s string) string {
	st := c.st
	keys := c.n.Keys
	t1 := keys.Get("T1")
	o := op.Op{ChainID: st.ChainID(), NotAfter: opgen.At(c.now)}
	f := &sdOp{id: sdFake, k: s, by: opgen.Root}
	var tx []byte
	switch s {
	case "grant":
		if _, ok := st.KeyByID(t1.ID); ok {
			return "fake"
		}
		if _, ok := c.subject("B"); ok {
			return "fake"
		}
		o.Kind, o.Counter = op.KindGrant, st.Control().RootCounter+1
		o.Body.Grant = op.Grant{Subject: t1.Pub, Label: []byte("b"), Caps: opgen.Caps(opgen.Admin("t2")), NodeLimit: 2, DeviceLimit: 2,
			FactLimit: 100, Term: opgen.At(c.now + 4)}
		tx = strangerSign(c.t, &o, true, t1)
	case "allow":
		a := keys.Get("A1")
		k, ok := c.kid(a.ID)
		e0, ok0 := c.eraOf(0)
		if !ok || !ok0 {
			return "fake"
		}
		o.Kind, o.Author, o.HasEra, o.Era, o.Counter = op.KindAssert, a.ID, true, opgen.EraRefOf(st, e0), st.Key(k).Counter+1
		o.Body.Assert.Fact = op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.PathTag, Path: opgen.Path("t1")},
			Destination: op.Tag{Kind: op.PathTag, Path: opgen.Path("t1")},
			Ports:       must1(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must1(op.NewPrefixes())}
		tx = strangerSign(c.t, &o, false)
		f.by = "A"
	default:
		o.Kind, o.Counter = op.KindRootKeys, st.Control().RootCounter+1
		o.Body.RootKeys = op.RootKeys{Keys: must1(op.NewPubKeys(t1.Pub)), Threshold: 1}
		tx = strangerSign(c.t, &o, true, t1)
	}
	f.author, f.counter, f.tx = o.Author, o.Counter, tx
	c.fake = f
	kid, _ := c.kidOf(o.Author)
	if why := c.effect(tx, opgen.At(c.now)); why != "" {
		return why
	}
	c.txs[sdFake] = tx
	if s == "grant" || s == "allow" {
		c.refs[sdFake] = sdRef{kid: kid, counter: o.Counter}
		if s == "grant" {
			c.caps[sdFake] = opgen.Admin("t2")
		}
	}
	c.insert(sdEntry{id: sdFake, tau: c.now})
	return ""
}

func (c *sdCase) cycle(a int, b state.EID) bool {
	ea, _ := c.eraOf(a)
	for x, n := b, 0; x != state.NoEra; x, n = c.st.Era(x).Issuer, n+1 {
		if x == ea || n > c.st.Eras() {
			return true
		}
	}
	return false
}

func (c *sdCase) forge(f sdForg) string {
	st := c.st
	switch f.k {
	case "force":
		return c.force(f.a, f.b)
	case "carry":
		return c.carry(f.a, f.b)
	case "farea", "fdst":
		if x, ok := c.factOf(f.a); ok {
			return c.flipArea(x, f.k == "fdst")
		}
	case "esubj":
		e, ok := c.eraOf(f.a)
		k, known := c.subject(f.s)
		if ok && known {
			return c.editEra(e, func(era *state.Era, _ *[]byte) { era.Subject = k })
		}
	case "fake":
		return c.fakeOp(f.s)
	case "term":
		if e, ok := c.eraOf(f.a); ok {
			st.ExtendEra(e, st.Era(e).Term+2*opgen.Unit)
		}
	case "issuer":
		e, ok := c.eraOf(f.a)
		if !ok {
			break
		}
		if f.b == opgen.NoEra {
			st.AdoptEra(e, state.NoEra, state.NoKey)
			break
		}
		b, ok := c.eraOf(f.b)
		if !ok {
			return "dangling"
		}
		if c.cycle(f.a, b) {
			return "cycle"
		}
		st.AdoptEra(e, b, st.Era(b).Subject)
	case "basis":
		x, ok := c.factOf(f.a)
		b, okb := c.eraOf(f.b)
		if ok && okb {
			st.AdoptFact(x, b, st.Era(b).Subject)
		}
	case "caps":
		e, ok := c.eraOf(f.a)
		if !ok || sdSubset(opgen.Admin("t2"), c.caps[f.a]) {
			break
		}
		union := slices.Clone(c.caps[f.a])
		for _, x := range opgen.Admin("t2") {
			if !slices.Contains(union, x) {
				union = append(union, x)
			}
		}
		c.caps[f.a] = union
		return c.editEra(e, func(_ *state.Era, caps *[]byte) { *caps = opgen.Caps(union).Bytes() })
	case "lim":
		if e, ok := c.eraOf(f.a); ok {
			return c.editEra(e, func(era *state.Era, _ *[]byte) { era.NodeLimit++; era.DeviceLimit++ })
		}
	case "key":
		t1 := c.n.Keys.Get("T1").Pub
		if f.s == opgen.Root {
			if roots, _ := st.Root(); st.Key(roots[0]).ID != t1.ID() {
				keys := must1(op.NewPubKeys(t1))
				st.SetRootKeys(&keys, 1)
			}
			break
		}
		k, ok := c.subject(f.s)
		if !ok {
			return "dangling"
		}
		if st.Key(k).ID == t1.ID() {
			break
		}
		return c.reload(map[sdRecKey][]byte{{state.SectionKeys, uint32(k)}: c.keyRec(k, func(_ *state.Key, raw *[]byte) {
			*raw = slices.Clone(t1.Bytes)
		})})
	case "ungo":
		x, ok := c.factOf(f.a)
		if !ok || st.Fact(x).GoneAt == 0 {
			break
		}
		edits := map[sdRecKey][]byte{{state.SectionFacts, uint32(x)}: c.factGone(x, 0)}
		if st.IsHolder(x) {
			h := st.HolderKey(x)
			edits[sdRecKey{state.SectionKeys, uint32(h)}] = c.keyRec(h, func(key *state.Key, _ *[]byte) { key.Dead = false })
		}
		return c.reload(edits)
	case "unclose":
		if e, ok := c.eraOf(f.a); ok {
			st.CloseEra(e, 0)
		}
	case "unrevoke":
		k, ok := c.subject(f.s)
		if !ok || st.Key(k).RevokedAt == 0 {
			break
		}
		return c.reload(map[sdRecKey][]byte{{state.SectionKeys, uint32(k)}: c.keyRec(k, func(key *state.Key, _ *[]byte) {
			key.RevokedAt, key.Dead = 0, false
		})})
	case "close":
		if e, ok := c.eraOf(f.a); ok && f.b >= 0 && f.b <= c.now {
			st.CloseEra(e, opgen.At(f.b))
		}
	case "time":
		out := make([]sdEntry, 0, len(c.list))
		for _, e := range c.list {
			if e.id == f.a {
				e.tau = max(0, e.tau+f.b)
			}
			if !slices.Contains(out, e) {
				out = append(out, e)
			}
		}
		c.list = c.sorted(out)
	case "drop":
		c.list = slices.DeleteFunc(c.list, func(e sdEntry) bool { return e.id == f.a })
	case "erase":
		if e, ok := c.eraOf(f.a); ok && f.b >= 0 && f.b <= c.now {
			st.CloseEra(e, opgen.At(f.b))
			c.list = slices.DeleteFunc(c.list, func(e sdEntry) bool { return e.id == f.a })
		}
	}
	st.Commit()
	return ""
}

func (c *sdCase) topUp() {
	src := slices.Clone(c.list)
	for j, o := range c.ops {
		if o.applied && !slices.ContainsFunc(src, func(e sdEntry) bool { return e.id == j }) {
			src = append(src, sdEntry{id: j, tau: o.tm})
		}
	}
	got, err := c.build(c.st, c.sorted(src))
	if err != nil {
		return
	}
	for _, e := range got {
		if !slices.ContainsFunc(c.list, func(x sdEntry) bool { return x.id == e.id }) {
			c.insert(e)
		}
	}
}

func (c *sdCase) refers(o *sdOp) []int {
	var out []int
	if o.era >= 0 {
		out = append(out, o.era)
	}
	if o.x >= 0 {
		out = append(out, o.x)
	}
	return out
}

func (c *sdCase) aliased(id int) bool {
	o := &c.ops[id]
	if o.applied || sdRevoke(o.k) {
		return false
	}
	return slices.ContainsFunc(c.ops, func(x sdOp) bool {
		return x.id != id && x.author == o.author && x.counter == o.counter && !sdRevoke(x.k)
	})
}

func (c *sdCase) final() string {
	for i := range c.ops {
		for _, r := range c.refers(&c.ops[i]) {
			if r < len(c.ops) && c.aliased(r) {
				return "alias"
			}
		}
	}
	labels := map[op.KeyID]int{}
	for _, e := range c.list {
		if e.id != sdFake {
			for _, r := range c.refers(&c.ops[e.id]) {
				if c.resigned[r] {
					return "counter"
				}
			}
		}
		env := decodeTx(c.t, c.txOf(e.id))
		x := &env.Op
		if x.HasEra && !sdEraFree(x.Kind) && !c.carried[e.id] {
			if _, ok := c.st.EraByRef(x.Era); !ok {
				return "dangling"
			}
		}
		if x.Kind == op.KindGrant && x.Body.Grant.Label != nil {
			labels[x.Body.Grant.Subject.ID()]++
		}
	}
	for _, n := range labels {
		if n > 1 {
			return "label"
		}
	}
	return ""
}

func (c *sdCase) representable() string {
	st := c.st
	if _, err := sdReload(st, nil); err != nil {
		seen := map[op.KeyID]bool{}
		dup := false
		for i := range st.Keys() {
			id := st.Key(state.KID(i)).ID
			dup = dup || seen[id]
			seen[id] = true
		}
		if !dup {
			return "structure"
		}
	}
	at, w := opgen.At(c.now), st.Params().OrphanWindow
	in := func(e state.EID) bool {
		d := st.Death(e)
		return at < d || at-d < w
	}
	base := map[state.EID]bool{}
	for i := range st.Eras() {
		if e := state.EID(i); st.OwnAlive(e, at) && in(e) {
			base[e] = true
		}
	}
	for i := range st.Facts() {
		if f := st.Fact(state.FID(i)); f.GoneAt == 0 && f.Basis != state.NoEra && in(f.Basis) {
			base[f.Basis] = true
		}
	}
	checked := map[state.KID]bool{}
	for e := range base {
		checked[st.Era(e).Subject] = true
		if iss := st.Era(e).Issuer; iss != state.NoEra {
			checked[st.Era(iss).Subject] = true
		}
	}
	for _, f := range c.forgs {
		if f.k != "key" || f.s == opgen.Root {
			continue
		}
		if k, ok := c.subject(f.s); ok && !checked[k] {
			return "unresolved"
		}
	}
	return ""
}

func (c *sdCase) revokeOrder() bool {
	for i, a := range c.list {
		for _, b := range c.list[i+1:] {
			ka, kb := c.keyOf(a.id), c.keyOf(b.id)
			if ka == kb && a.id > b.id && (sdRevoke(c.kind(a.id)) || sdRevoke(c.kind(b.id))) {
				return true
			}
		}
	}
	return false
}

func (c *sdCase) label() string {
	switch c.origin {
	case sdDefect:
		return c.g.kind
	case sdUnforged:
		return c.g.kind + " unforged"
	}
	return "random"
}

func (c *sdCase) revokeTwice() bool {
	for i, a := range c.list {
		for _, b := range c.list[i+1:] {
			if a.id == b.id && sdRevoke(c.kind(a.id)) {
				return true
			}
		}
	}
	return false
}

func (c *sdCase) keyOf(id int) string {
	if id == sdFake {
		return "fake"
	}
	return c.ops[id].key
}

func (c *sdCase) verify() {
	var control, pages []Entry
	for i, e := range c.list {
		en := Entry{Height: uint64(i + 1), Time: opgen.At(e.tau), Tx: c.txOf(e.id)}
		if k := c.kind(e.id); k == "rootKeys" {
			control = append(control, en)
		} else {
			pages = append(pages, en)
		}
	}
	in := &snapInput{doc: c.doc, control: control, entries: pages, bounds: Bounds{Height: uint64(len(c.list) + 1), Time: opgen.At(c.now)}}
	f, err := in.file(c.t, c.st, &c.p)
	if errors.Is(err, ErrSequence) {
		c.verdict = err
		return
	}
	if err != nil {
		c.fatalf("snapshot file: %v", err)
	}
	tr := trustOf(&f, c.doc)
	if !c.q {
		tr.AppHash = c.n.S.AppHash()
	}
	_, c.verdict = Verify(f.Append(nil), &tr, &c.p)
}

func sdErrName(err error) string {
	for _, e := range sdErrs {
		if errors.Is(err, e.err) {
			return e.name
		}
	}
	return "other"
}

func (c *sdCase) keyName(id op.KeyID) string {
	for _, n := range sdKeyNames {
		if c.n.Keys.Get(n).ID == id {
			return n
		}
	}
	return "?"
}

func (c *sdCase) modelID(kid state.KID, counter uint64) int {
	for _, id := range slices.Sorted(maps.Keys(c.refs)) {
		if r := c.refs[id]; r.kid == kid && r.counter == counter {
			return id
		}
	}
	c.fatalf("record of key %d, counter %d has no model id (forgeries %v)", kid, counter, c.forgs)
	return -1
}

var sdActs = map[op.Action]string{op.ActGrant: "grant", op.ActEnroll: "enroll", op.ActEnrollOwn: "own", op.ActRule: "rule",
	op.ActRoute: "route", op.ActPool: "pool"}

func (c *sdCase) capsLit(raw []byte) string {
	caps, err := op.ParseCaps(raw)
	if err != nil {
		c.fatalf("era caps: %v", err)
	}
	var out []opgen.Cap
	for cur := caps.Cursor(); cur.Next(); {
		cp := cur.Cap()
		for a := cp.Area.Cursor(); a.Next(); {
			out = append(out, opgen.Cap{Act: sdActs[cp.Action], Area: sdArea(a.AreaItem().Path)})
		}
	}
	return sdCapsLit(out)
}

func (c *sdCase) tagName(t op.Tag) string {
	if t.Kind == op.PathTag {
		return sdArea(t.Path)
	}
	k, ok := c.st.KeyByID(t.Subject)
	if !ok {
		c.fatalf("tag of an unknown subject")
	}
	return sdName(c.st, k)
}

func (c *sdCase) factRow(f state.FID) string {
	st := c.st
	fact := st.Fact(f)
	basis := opgen.NoEra
	if fact.Basis != state.NoEra {
		b := st.Era(fact.Basis)
		basis = c.modelID(b.RefAuthor, b.RefCounter)
	}
	var kind, key, owner, area, dst string
	switch fact.Kind {
	case state.FactNode:
		n := st.Node(f)
		kind, key = "node", c.keyName(st.Key(n.Key).ID)
		if n.Personal {
			owner = sdName(st, n.Subject)
		} else {
			area = sdArea(st.NodeArea(f))
		}
	case state.FactPool:
		kind, key, area = "pool", c.keyName(st.Key(st.Pool(f).Key).ID), sdArea(st.PoolArea(f))
	case state.FactAllow:
		a := st.FactAsOp(f)
		kind, area, dst = "allow", c.tagName(a.Source), c.tagName(a.Destination)
	default:
		c.fatalf("fact kind %d", fact.Kind)
	}
	id := c.modelID(fact.RefAuthor, fact.RefCounter)
	return fmt.Sprintf("%d -> (%q, %d, %q, %q, %q, %q, %q, %d)", id, kind, basis, sdName(st, fact.Author), key, owner, area, dst,
		c.tauOrNone(fact.GoneAt))
}

func (c *sdCase) tauOrNone(t uint64) int {
	if t == 0 {
		return -1
	}
	return sdTau(t)
}

func (c *sdCase) summarize() {
	st := c.st
	var eras, facts, subjs []string
	type row struct {
		id int
		s  string
	}
	var es, fs []row
	for i := range st.Eras() {
		e := st.Era(state.EID(i))
		issuer := opgen.NoEra
		if e.Issuer != state.NoEra {
			x := st.Era(e.Issuer)
			issuer = c.modelID(x.RefAuthor, x.RefCounter)
		}
		if e.DeviceLimit != e.NodeLimit {
			c.fatalf("era %d: device limit %d, node limit %d", i, e.DeviceLimit, e.NodeLimit)
		}
		id := c.modelID(e.RefAuthor, e.RefCounter)
		es = append(es, row{id, fmt.Sprintf("%d -> (%q, %d, %q, %s, %d, %d, %d)", id, sdName(st, e.Subject), issuer, sdName(st, e.Author),
			c.capsLit(st.EraCaps(state.EID(i))), e.NodeLimit, sdTau(e.Term), c.tauOrNone(e.ClosedAt))})
	}
	for i := range st.Facts() {
		f := state.FID(i)
		fs = append(fs, row{c.modelID(st.Fact(f).RefAuthor, st.Fact(f).RefCounter), c.factRow(f)})
	}
	for _, rs := range [][]row{es, fs} {
		slices.SortFunc(rs, func(a, b row) int { return a.id - b.id })
	}
	for _, r := range es {
		eras = append(eras, r.s)
	}
	for _, r := range fs {
		facts = append(facts, r.s)
	}
	for i := range st.Keys() {
		k := st.Key(state.KID(i))
		if k.Role == state.RoleSubject {
			subjs = append(subjs, fmt.Sprintf("%q -> (%q, %d)", sdName(st, state.KID(i)), c.keyName(k.ID), c.tauOrNone(k.RevokedAt)))
		}
	}
	slices.Sort(subjs)
	roots, _ := st.Root()
	c.summary = fmt.Sprintf("(Map(%s), Map(%s), Map(%s), %q)", strings.Join(eras, ", "), strings.Join(facts, ", "), strings.Join(subjs, ", "),
		c.keyName(st.Key(roots[0]).ID))
}

func (g *sdGen) forgeries(c *sdCase) []sdForg {
	v := sdNewView(c.n, g.steps)
	var out []sdForg
	n := []int{0, 0, 1, 1, 1, 1, 2, 2, 3}[g.pick(9)]
	var rejected, revokes []int
	for i, o := range c.ops {
		if !o.applied {
			rejected = append(rejected, i)
		}
		if sdRevoke(o.k) {
			revokes = append(revokes, i)
		}
	}
	eras, facts := v.eras(nil), v.facts(nil)
	checkedEras, checkedFacts := v.eras(v.checkedEra), v.facts(v.checkedFact)
	era := func() (int, bool) {
		if len(checkedEras) > 0 && g.chance(75) {
			return sdOne(g, checkedEras)
		}
		return sdOne(g, eras)
	}
	fact := func() (int, bool) {
		if len(checkedFacts) > 0 && g.chance(75) {
			return sdOne(g, checkedFacts)
		}
		return sdOne(g, facts)
	}
	carried := make([]int, 0, len(c.built))
	for _, e := range c.built {
		carried = append(carried, e.id)
	}
	created := func(id int) int {
		if id == sdFake {
			return c.now
		}
		return c.ops[id].tm
	}
	var subjects []string
	for _, s := range sdSubjects {
		if c.n.SubjectKey(s) != "" {
			subjects = append(subjects, s)
		}
	}
	kinds := slices.Clone(sdForgKinds)
	if len(v.facts(func(id int) bool { return v.fact(id).GoneAt != 0 })) > 0 {
		kinds = append(kinds, sdWeight{"ungo", 40})
	}
	if slices.ContainsFunc(c.ops, func(o sdOp) bool { return o.k == "revokeSubj" && o.applied }) {
		kinds = append(kinds, sdWeight{"unrevoke", 12})
	}
	fake := false
	for len(out) < n {
		f := sdForg{k: g.weighted(kinds)}
		ok := true
		var pending []int
		for _, r := range rejected {
			if !slices.Contains(out, sdForg{k: "force", a: r}) && !slices.Contains(out, sdForg{k: "force", a: r, b: 1}) {
				pending = append(pending, r)
			}
		}
		if len(pending) > 0 && g.chance(45) {
			f.k = "force"
			rejected = pending
		}
		switch f.k {
		case "force":
			pool := rejected
			if len(pool) == 0 || len(revokes) > 0 && g.chance(30) {
				pool = revokes
			}
			f.a, ok = sdOne(g, pool)
			if g.chance(20) {
				f.b = 1
			}
		case "carry":
			pool := rejected
			if len(pool) == 0 || g.chance(30) {
				pool = make([]int, len(c.ops))
				for i := range pool {
					pool[i] = i
				}
			}
			f.a, ok = sdOne(g, pool)
		case "fake":
			f.s = []string{"grant", "allow", "rootKeys"}[g.pick(3)]
			ok = !fake
			fake = true
		case "term", "caps", "lim", "unclose":
			f.a, ok = era()
		case "close", "erase":
			f.a, ok = era()
			if ok {
				f.b = created(f.a) + g.pick(c.now-created(f.a)+1)
			}
		case "issuer":
			f.a, ok = era()
			roots := v.eras(func(id int) bool { return id != f.a && v.rootIssued(id) })
			f.b = opgen.NoEra
			if b, okb := sdOne(g, roots); okb && g.chance(75) {
				f.b = b
			}
		case "esubj":
			f.a, ok = era()
			if ok {
				f.s, ok = sdOne(g, subjects)
			}
		case "basis":
			f.a, ok = fact()
			if ok {
				f.b, ok = sdOne(g, eras)
			}
		case "farea", "fdst":
			f.a, ok = fact()
		case "key":
			names := append([]string{opgen.Root}, subjects...)
			f.s = names[g.pick(len(names))]
		case "ungo":
			f.a, ok = sdOne(g, v.facts(func(id int) bool { return v.fact(id).GoneAt != 0 }))
		case "unrevoke":
			var revoked []string
			for _, s := range subjects {
				if k, known := c.n.S.KeyByID(c.n.Keys.Get(c.n.SubjectKey(s)).ID); known && c.n.S.Key(k).RevokedAt != 0 {
					revoked = append(revoked, s)
				}
			}
			f.s, ok = sdOne(g, revoked)
		case "drop":
			pool := slices.Clone(carried)
			if fake {
				pool = append(pool, sdFake)
			}
			f.a, ok = sdOne(g, pool)
		case "time":
			f.a, ok = sdOne(g, carried)
			f.b = []int{-1, 1, 1, 2}[g.pick(4)]
		}
		if ok {
			out = append(out, f)
		}
	}
	return out
}

func (c *sdCase) run() string {
	removal := func(f sdForg) bool { return f.k == "drop" || f.k == "erase" }
	for _, f := range c.forgs {
		if !removal(f) {
			if why := c.forge(f); why != "" {
				return why
			}
		}
	}
	c.topUp()
	for _, f := range c.forgs {
		if removal(f) {
			if why := c.forge(f); why != "" {
				return why
			}
		}
	}
	if why := c.final(); why != "" {
		return why
	}
	if why := c.representable(); why != "" {
		return why
	}
	c.summarize()
	c.verify()
	if errors.Is(c.verdict, ErrNarrow) || errors.Is(c.verdict, ErrUniqueNow) {
		return sdErrName(c.verdict)
	}
	return ""
}

func sdNewCase(t testing.TB, seed uint64) (*sdCase, []string) {
	g := &sdGen{rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))}
	g.history()
	switch {
	case g.broken:
		return nil, []string{"template " + g.kind}
	case len(g.n.Ops) == 0:
		return nil, []string{"empty"}
	}
	c := sdCaseOf(t, g)
	var discarded []string
	for attempt := range 3 {
		forgs, q, origin := g.plan, len(g.plan) > 0 || !g.chance(15), sdDefect
		switch {
		case !g.planned || attempt > 0:
			forgs, q, origin = g.forgeries(c), !g.chance(15), sdRandom
		case len(g.plan) == 0:
			origin = sdUnforged
		}
		why := c.attempt(forgs, q)
		if why == "" {
			c.origin = origin
			return c, discarded
		}
		discarded = append(discarded, why)
	}
	return nil, discarded
}

func sdCaseOf(t testing.TB, g *sdGen) *sdCase {
	c := &sdCase{t: t, g: g, p: DefaultParams(), n: g.n, ops: sdModelOps(g.n, g.steps), now: g.n.T, doc: netInput(t, g.n).doc}
	c.honest()
	return c
}

func (c *sdCase) attempt(forgs []sdForg, q bool) string {
	c.forgs, c.q = forgs, q
	st, err := sdReload(c.n.S, nil)
	if err != nil || st.AppHash() != c.n.S.AppHash() {
		c.fatalf("a reloaded state differs: %v", err)
	}
	c.st, c.list, c.fake = st, slices.Clone(c.built), nil
	c.refs, c.caps, c.forced, c.carried, c.resigned = map[int]sdRef{}, map[int][]opgen.Cap{}, map[int]bool{}, map[int]bool{}, map[int]bool{}
	c.txs, c.ctrs = map[int][]byte{}, map[int]uint64{}
	for i, o := range c.ops {
		switch {
		case !o.applied:
		case o.k == "grant":
			c.caps[i] = o.caps
			fallthrough
		case o.k == "enroll" || o.k == "pool" || o.k == "allow":
			kid, _ := c.kidOf(o.author)
			c.refs[i] = sdRef{kid: kid, counter: o.counter}
		}
	}
	return c.run()
}

func (c *sdCase) applied() []string {
	var out []string
	for i, o := range c.ops {
		if o.applied {
			out = append(out, fmt.Sprint(i))
		}
	}
	return out
}

func sdListLit(es []sdEntry) string {
	if len(es) == 0 {
		return "List()"
	}
	parts := make([]string, len(es))
	for i, e := range es {
		parts[i] = fmt.Sprintf("(%d, %d)", e.id, e.tau)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func (c *sdCase) emit(b *strings.Builder, name string) {
	var kinds, forgs, ops, sigs []string
	for i, o := range c.ops {
		k := o.k
		if o.thief {
			k += "*"
		}
		if c.g.seeded(i) {
			k += "~"
		}
		if !o.applied {
			k += "!"
		}
		kinds = append(kinds, k)
		ops = append(ops, o.lit())
		for _, s := range o.signers {
			if p := fmt.Sprintf("(%d, %q)", o.id, s); !slices.Contains(sigs, p) {
				sigs = append(sigs, p)
			}
		}
	}
	fl := [3]string{"NOF", "NOF", "NOF"}
	for i, f := range c.forgs {
		forgs = append(forgs, f.k)
		fl[i] = f.lit()
	}
	verdict := "accepted"
	if c.verdict != nil {
		verdict = "refused " + sdErrName(c.verdict)
	}
	var classes []string
	if c.revokeOrder() {
		classes = append(classes, "revoke-reordered")
	}
	if c.revokeTwice() {
		classes = append(classes, "revoke-twice")
	}
	class := ""
	if len(classes) > 0 {
		class = " | class: " + strings.Join(classes, " ")
	}
	fmt.Fprintf(b, "  // ops: %s | forgeries: %s | q: %v | go: %s | case: %s%s\n", strings.Join(kinds, " "), strings.Join(forgs, " "), c.q,
		verdict, c.label(), class)
	fmt.Fprintf(b, "  run %s = initH([\n      %s,\n    ], Set(%s), %d)\n", name, strings.Join(ops, ",\n      "), strings.Join(sigs, ", "), c.now)
	fmt.Fprintf(b, "    .expect(applied == Set(%s) and built == %s\n      and summary(forged(%s, %s, %s).st) == %s)\n",
		strings.Join(c.applied(), ", "), sdListLit(c.built), fl[0], fl[1], fl[2], c.summary)
	deliver := fmt.Sprintf("deliverOps(%v, %s, %s, %s, %s)", c.q, fl[0], fl[1], fl[2], sdListLit(c.list))
	if c.verdict == nil {
		fmt.Fprintf(b, "    .then(%s)\n\n", deliver)
	} else {
		fmt.Fprintf(b, "    .then(%s.fail())\n\n", deliver)
	}
}

const sdHeader = `module snapdiff {
  import snapshot(MUTANTS = Set()).* from "./snapshot"

  pure def mop(id: int, k: str, by: str, era: int, key: str, co: str, ch: int, tm: int, x: int, subj: str, caps: Set[Cap], lim: int,
               term: int, area: str, dst: str): Op =
    { id: id, k: k, by: by, era: era, key: key, co: co, ch: ch, na: tm + W, x: x, subj: subj, caps: caps, lim: lim, term: term,
      area: area, dst: dst }

  action initH(sd: List[Op], sg: Set[(int, str)], now: int): bool = all {
    t' = now, signed' = sd,
    sigs' = sg.map(p => (sd[p._1], p._2)),
    acc' = { on: false, fresh: false, q: false, sn: NOSNAP },
    mem' = { on: false, fresh: false, q: false, sn: NOSNAP, view: Set(), at: 0, pool: -1 },
  }

  val applied: Set[int] = foldp(natSeq(t))._2.foldl(Set(), (z, p) => z.union(Set(p._1.id)))
  pure def idsOf(ops: List[COp]): List[(int, int)] = ops.foldl(List(), (z, p) => z.append((p._1.id, p._2)))
  val built: List[(int, int)] = idsOf(build(ALL, 0, t).ops)
  pure def flip(a: str): str = if (a == "t1") "t2" else if (a == "t2") "t1" else a
  def carryOp(sn: Snap, o: Op, b: int): Snap =
    if (NARROW.contains(o.k) and not(isProof(o))) sn else { ...sn, ops: ins(sn.ops, (o, imin(nt(o) + b, sn.T))) }
  def forgeX(sn: Snap, f: Forg): Snap = {
    val st = sn.st
    val fa = fc(st, f.a)
    if (f.k == "farea") (if (isFact(st, f.a) and fa.owner == "" and AREAS.contains(fa.area))
      { ...sn, st: { ...st, facts: st.facts.put(f.a, { ...fa, area: flip(fa.area) }) } } else sn)
    else if (f.k == "fdst") (if (isFact(st, f.a) and fa.kind == "allow" and AREAS.contains(fa.dst))
      { ...sn, st: { ...st, facts: st.facts.put(f.a, { ...fa, dst: flip(fa.dst) }) } } else sn)
    else if (f.k == "esubj") (if (isEra(st, f.a) and sb(st, f.s).key != "")
      { ...sn, st: { ...st, eras: st.eras.put(f.a, { ...er(st, f.a), subj: f.s }) } } else sn)
    else if (f.k == "carry") (if (f.a < signed.length()) carryOp(sn, signed[f.a], f.b) else sn)
    else forge(sn, f)
  }
  def finishX(b: Snap, ap: List[COp], fs: List[Forg]): Snap = {
    val a = fs.select(f => not(removal(f))).foldl(b, (z, f) => forgeX(z, f))
    fs.select(f => removal(f)).foldl(topUp(a, ap), (z, f) => forgeX(z, f))
  }
  def forged(f1: Forg, f2: Forg, f3: Forg): Snap = finishX(build(ALL, 0, t), forkRun(ALL, 0, t)._2, [f1, f2, f3])
  pure def summary(st: State): (int -> (str, int, str, Set[Cap], int, int, int), int -> (str, int, str, str, str, str, str, int),
                                str -> (str, int), str) = (
    st.eras.keys().mapBy(x => (er(st, x).subj, er(st, x).issuer, er(st, x).by, er(st, x).caps, er(st, x).lim, er(st, x).term,
      er(st, x).closedAt)),
    st.facts.keys().mapBy(i => (fc(st, i).kind, fc(st, i).basis, fc(st, i).by, fc(st, i).key, fc(st, i).owner,
      if (fc(st, i).owner != "") "" else fc(st, i).area, fc(st, i).dst, fc(st, i).gone)),
    st.subjs.keys().filter(s => sb(st, s).key != "").mapBy(s => (sb(st, s).key, sb(st, s).revokedAt)),
    st.root)
  pure def opOf(pool: List[Op], id: int): Op = pool.foldl(NOOP, (z, o) => if (o.id == id) o else z)
  def withList(sn: Snap, l: List[(int, int)]): Snap = {
    val pool = signed.concat(sn.ops.foldl(List(), (z, p) => z.append(p._1)))
    { ...sn, ops: l.foldl(List(), (z, p) => z.append((opOf(pool, p._1), p._2))) }
  }
  action deliverOps(q: bool, f1: Forg, f2: Forg, f3: Forg, l: List[(int, int)]): bool = {
    val sn = withList(forged(f1, f2, f3), l)
    all {
      clientOk(sn, if (q) sn.st else honest, true),
      acc' = { on: true, fresh: true, q: q, sn: sn },
      t' = t, signed' = signed, sigs' = sigs, mem' = { ...mem, fresh: false },
    }
  }

`

func TestSnapshotDifferential(t *testing.T) {
	out := os.Getenv("WRIT_SNAPDIFF_OUT")
	want := 40
	if out != "" {
		want = 1600
	}
	if v := os.Getenv("WRIT_SNAPDIFF_CASES"); v != "" {
		if _, err := fmt.Sscan(v, &want); err != nil {
			t.Fatal(err)
		}
	}
	base := uint64(1)
	if v := os.Getenv("WRIT_SNAPDIFF_SEED"); v != "" {
		if _, err := fmt.Sscan(v, &base); err != nil {
			t.Fatal(err)
		}
	}
	var shards [sdShards]strings.Builder
	for k := range shards {
		shards[k].WriteString(sdHeader)
	}
	skipped := map[string]int{}
	var origins [3]int
	emitted, attempts := 0, 0
	for i := uint64(0); emitted < want && i < uint64(want)*8; i++ {
		c, discarded := sdNewCase(t, base+i)
		attempts += len(discarded)
		for _, why := range discarded {
			skipped[why]++
		}
		if c == nil {
			continue
		}
		attempts++
		origins[c.origin]++
		c.emit(&shards[emitted%sdShards], fmt.Sprintf("s%dn%dTest", emitted%sdShards, emitted))
		emitted++
	}
	if emitted < want {
		t.Fatalf("%d cases generated of %d", emitted, want)
	}
	var reasons []string
	for k, n := range skipped {
		reasons = append(reasons, fmt.Sprintf("%s %d", k, n))
	}
	slices.Sort(reasons)
	kinds := fmt.Sprintf("%d with a template's defect, %d of a template's history unforged, %d with random forgeries",
		origins[sdDefect], origins[sdUnforged], origins[sdRandom])
	t.Logf("%d cases (%s) of %d attempts, discarded: %s", emitted, kinds, attempts, strings.Join(reasons, ", "))
	if out == "" {
		return
	}
	for k := range shards {
		fmt.Fprintf(&shards[k], "  // cases %d (%s) of %d attempts; discarded: %s\n}\n", emitted, kinds, attempts, strings.Join(reasons, ", "))
		if err := os.WriteFile(fmt.Sprintf("%s_%d.qnt", out, k), []byte(shards[k].String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
