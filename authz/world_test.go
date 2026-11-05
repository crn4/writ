package authz

import (
	"crypto/ed25519"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const (
	now  uint64 = 1_800_000_000
	day         = params.Day
	term        = now + 30*day
)

func pub(name string) op.PubKey {
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, name)
	return op.PubKey{Alg: sig.Ed25519, Bytes: ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)}
}

func path(t testing.TB, labels ...string) op.Path {
	t.Helper()
	p, err := op.NewPath(labels...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func paths(t testing.TB, ps ...op.Path) op.Paths {
	t.Helper()
	l, err := op.NewPaths(ps...)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func capOf(t testing.TB, act op.Action, subtree bool, labels ...string) op.Cap {
	t.Helper()
	a, err := op.NewArea(op.AreaItem{Path: path(t, labels...), Subtree: subtree})
	if err != nil {
		t.Fatal(err)
	}
	return op.Cap{Action: act, Area: a}
}

func capsOf(t testing.TB, items ...op.Cap) op.Caps {
	t.Helper()
	c, err := op.NewCaps(items...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

type world struct {
	t       testing.TB
	s       *state.State
	r       Rules
	counter uint64
	refs    map[state.FID]op.FactRef
}

func newWorld(t testing.TB) *world {
	t.Helper()
	g := &state.Genesis{ChainID: []byte("writ-test"), Params: params.Default(), RootKeys: []op.PubKey{pub("root")}, Threshold: 1,
		Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: pub("anchor")}}}
	s, err := state.New(g)
	if err != nil {
		t.Fatal(err)
	}
	return &world{t: t, s: s, r: New(s), refs: map[state.FID]op.FactRef{}}
}

func (w *world) subject(name string) state.KID {
	return w.s.AddSubject(pub(name), []byte(name))
}

type eraSpec struct {
	subject state.KID
	issuer  state.EID
	caps    op.Caps
	limit   uint32
	term    uint64
	guards  []state.KID
}

func (w *world) era(e eraSpec) state.EID {
	if e.term == 0 {
		e.term = term
	}
	era := state.Era{Subject: e.subject, Issuer: e.issuer, NodeLimit: e.limit, DeviceLimit: e.limit, FactLimit: e.limit, Term: e.term,
		NGuards: uint8(len(e.guards))}
	copy(era.Guards[:], e.guards)
	return w.s.AddEra(era, e.caps.Bytes())
}

func (w *world) fact(author state.KID, basis state.EID) state.Fact {
	w.counter++
	return state.Fact{RefAuthor: author, RefCounter: w.counter, Basis: basis, Author: author}
}

func (w *world) register(f state.Fact, id state.FID) state.FID {
	w.s.RegisterFacts(f.RefAuthor, f.RefCounter, id, 1)
	w.refs[id] = op.FactRef{Author: w.s.Key(f.RefAuthor).ID, Counter: f.RefCounter}
	return id
}

func (w *world) node(author state.KID, basis state.EID, owner state.KID, area op.Path) state.FID {
	f := w.fact(author, basis)
	k := pub(string(rune('a'+w.counter)) + "node")
	wg := [op.WireGuardKeySize]byte{byte(w.counter), 1}
	spec := state.NodeSpec{Key: k, KeyID: k.ID(), WireGuard: wg, WireGuardID: op.WireGuardID(&wg), Name: []byte{'n', byte('a' + w.counter)}}
	if owner != state.NoKey {
		spec.Personal, spec.Subject = true, owner
	} else {
		spec.Area = area
	}
	return w.register(f, w.s.AddNode(f, &spec))
}

func (w *world) pool(author state.KID, basis state.EID, owner op.Path, limit uint32) state.FID {
	f := w.fact(author, basis)
	return w.register(f, w.s.AddPool(f, &op.Pool{Key: pub(string(rune('a'+w.counter)) + "pool"), Owner: owner, MemberLimit: limit}))
}

func (w *world) tag(author state.KID, basis state.EID, node state.FID, p op.Path) state.FID {
	f := w.fact(author, basis)
	return w.register(f, w.s.AddTag(f, node, p))
}

func (w *world) invite(author state.KID, basis state.EID, b *op.Invite) state.FID {
	f := w.fact(author, basis)
	return w.register(f, w.s.AddInvite(f, b, b.NodeLifetime))
}

func (w *world) eraAt(e state.EID) state.Era {
	if e == state.NoEra {
		return state.Era{}
	}
	return w.s.Era(e)
}

func (w *world) issue(a Actor, g *op.Grant) bool {
	return w.r.Issue(a, w.eraAt(a.Era), g)
}

func (w *world) guard(id op.KeyID) (state.KID, bool) {
	k, ok := w.r.SubjectKey(id)
	if !ok || !Guard(w.s.Key(k), w.s.NewestEraAlive(k, now)) {
		return state.NoKey, false
	}
	return k, true
}

func (w *world) entitled(a Actor, basis state.EID) bool {
	return Entitled(a, basis, w.s.Era(basis).Issuer)
}

func (w *world) extend(a Actor, e state.EID) bool {
	return Extend(a, w.s.Era(e).Issuer)
}

func (w *world) extendTerm(e state.EID, term, t uint64) bool {
	return ExtendTerm(w.s.Alive(e, t), w.s.Era(e).Term, term)
}

func (w *world) revokeEra(a Actor, e state.EID) bool {
	return RevokeEra(a, w.s.Era(e))
}

func (w *world) adoptable(a Actor, e state.EID, t uint64) bool {
	era := w.s.Era(e)
	return Adoptable(a, era, w.s.EraOrphan(e, t), w.s.Key(era.Subject))
}

func (w *world) adoptEra(a Actor, e state.EID) bool {
	return w.r.AdoptEra(a, w.eraAt(a.Era), w.s.Era(e))
}

func (w *world) factRight(a Actor, b *op.Fact, t uint64, assert bool) Verdict {
	node, v := w.r.Target(b)
	if v != OK {
		return v
	}
	if assert && node != state.NoFact && !w.s.HolderInForce(node, t) {
		return BadState
	}
	return w.r.FactRight(a, b, node)
}

func (w *world) retire(a Actor, author state.KID, id state.FID) bool {
	a.Author = author
	basis := w.s.Fact(id).Basis
	return w.r.Retire(a, id, basis, w.s.Era(basis).Issuer)
}

func (w *world) replace(a Actor, old state.FID, spec *state.NodeSpec, t uint64) Verdict {
	if w.s.Fact(old).Kind != state.FactNode || t >= w.s.NodeRemoval(old) {
		return BadState
	}
	basis := w.s.Fact(old).Basis
	if !Replace(a, w.s.Node(old), w.s.NodeArea(old), basis, w.s.Era(basis).Issuer, spec) {
		return NoRight
	}
	return OK
}

func (w *world) inviteOpen(inv state.FID, t uint64) bool {
	return InviteOpen(w.s.FactLive(inv, t), w.s.Invite(inv), t)
}
