package snapshot

import (
	"errors"
	"slices"
	"testing"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func forceOp(t testing.TB, st *state.State, tx []byte, tm uint64, use bool) {
	t.Helper()
	e := decodeTx(t, tx)
	o := &e.Op
	author, subject, era := state.NoKey, state.NoKey, state.NoEra
	if !o.Author.IsRoot() {
		k, ok := st.KeyByID(o.Author)
		if !ok {
			t.Fatalf("force: unknown author")
		}
		author = k
		if st.Key(k).Role == state.RoleSubject {
			subject = k
		}
	}
	if o.HasEra {
		x, ok := st.EraByRef(o.Era)
		switch {
		case ok:
			era = x
		case !sdEraFree(o.Kind):
			t.Fatalf("force: unknown era")
		}
	}
	base := state.Fact{RefAuthor: author, RefCounter: o.Counter, Basis: era, Author: subject}
	b := &o.Body
	switch o.Kind {
	case op.KindGrant:
		g := &b.Grant
		s, known := st.KeyByID(g.Subject.ID())
		if !known {
			s = st.AddSubject(g.Subject, g.Label)
		}
		st.AddEra(state.Era{RefAuthor: author, RefCounter: o.Counter, Subject: s, Issuer: era, Author: subject,
			NodeLimit: g.NodeLimit, DeviceLimit: g.DeviceLimit, FactLimit: g.FactLimit, Term: g.Term}, g.Caps.Bytes())
	case op.KindExtend:
		if x, ok := st.EraByRef(b.Extend.Era); ok && b.Extend.Term > st.Era(x).Term {
			st.ExtendEra(x, b.Extend.Term)
		}
	case op.KindRevokeEra:
		if x, ok := st.EraByRef(b.RevokeEra.Era); ok {
			st.CloseEra(x, tm)
		}
	case op.KindRevokeSubject:
		k, _ := st.KeyByID(b.RevokeSubject.Subject)
		st.RevokeSubject(k, tm)
	case op.KindEnroll:
		en := &b.Enroll
		spec := state.NodeSpec{Key: en.Node, KeyID: en.Node.ID(), WireGuard: en.WireGuard, WireGuardID: op.WireGuardID(&en.WireGuard),
			Name: en.Name, HasIPv4: en.HasIPv4, IPv4: en.IPv4}
		tags := en.Tags
		if en.Owner.Personal {
			spec.Personal = true
			spec.Subject, _ = st.KeyByID(en.Owner.Subject)
		} else {
			spec.Area = en.Owner.Area
		}
		node := st.AddNode(base, &spec)
		i := uint32(1)
		for c := tags.Cursor(); c.Next(); i++ {
			tag := base
			tag.RefIndex = i
			st.AddTag(tag, node, c.Path())
		}
		st.RegisterFacts(author, o.Counter, node, i)
	case op.KindPool:
		pool := st.AddPool(base, &b.Pool)
		i := uint32(1)
		for c := b.Pool.Tags.Cursor(); c.Next(); i++ {
			tag := base
			tag.RefIndex = i
			st.AddTag(tag, pool, c.Path())
		}
		st.RegisterFacts(author, o.Counter, pool, i)
	case op.KindAssert:
		f := &b.Assert.Fact
		var id state.FID
		switch f.Kind {
		case op.FactTag:
			node, _ := st.FactByRef(f.Node)
			id = st.AddTag(base, node, f.Tag)
		case op.FactRoute:
			node, _ := st.FactByRef(f.Node)
			id = st.AddRoute(base, node, f.Prefixes, f.DNS)
		default:
			rules := authz.New(st)
			id = st.AddAllow(base, f, rules.SubjectOf(f.Source), rules.SubjectOf(f.Destination))
		}
		st.RegisterFacts(author, o.Counter, id, 1)
	case op.KindAdopt:
		for c := b.Adopt.Eras.Cursor(); c.Next(); {
			x, _ := st.EraByRef(c.EraRef())
			st.AdoptEra(x, era, subject)
		}
		for c := b.Adopt.Facts.Cursor(); c.Next(); {
			f, _ := st.FactByRef(c.FactRef())
			st.AdoptFact(f, era, subject)
		}
	case op.KindRetire:
		f, _ := st.FactByRef(b.Retire.Node)
		st.Retire(f, tm)
	case op.KindAnchorSet:
		st.SetAnchors(&b.AnchorSet.Remove, &b.AnchorSet.Add, tm)
	case op.KindRootKeys:
		st.SetRootKeys(&b.RootKeys.Keys, b.RootKeys.Threshold)
	default:
		t.Fatalf("force: kind %d", o.Kind)
	}
	if !o.Kind.IsRevoke() {
		st.Touch(author, o.Counter, tm, author != state.NoKey)
	}
	st.Commit()
}

type forged struct {
	t       testing.TB
	full    *opgen.Net
	st      *state.State
	src     sliceSource
	app     [32]byte
	H, T    uint64
	drops   [][]byte
	moves   map[int]int
	carried []Entry
}

func scenario(t testing.TB, name string) *opgen.Net {
	t.Helper()
	sc, ok := opgen.ByName(name)
	if !ok {
		t.Fatalf("no scenario %s", name)
	}
	return opgen.Run(sc)
}

func newForged(t testing.TB, n *opgen.Net, keep func(i int) bool) *forged {
	t.Helper()
	fx := &forged{t: t, full: n, moves: map[int]int{}}
	last := uint64(0)
	for _, s := range n.Ops {
		last = s.Height
	}
	fx.H, fx.T = last+1, opgen.At(n.T)
	fx.app = n.S.AppHash()
	if keep == nil {
		fx.st = n.S
		for _, s := range n.Ops {
			if s.Applied() && s.K != "regen" {
				fx.src = append(fx.src, Entry{Height: s.Height, Time: opgen.At(s.Time), Tx: s.Tx})
			}
		}
		return fx
	}
	fresh := opgen.NewNet()
	chain := fold.NewReplica(fresh.S, fold.Ed25519P256{}, opgen.Start)
	for i, s := range n.Ops {
		if !keep(i) || s.K == "regen" {
			continue
		}
		errs := []error{nil}
		if _, err := chain.Replay([][]byte{s.Tx}, opgen.At(s.Time), errs); err != nil {
			t.Fatal(err)
		}
		if errs[0] == nil {
			fx.src = append(fx.src, Entry{Height: s.Height, Time: opgen.At(s.Time), Tx: s.Tx})
		}
	}
	fx.st = fresh.S
	return fx
}

func (fx *forged) era(i int) state.EID {
	s := fx.full.Ops[i]
	e, ok := fx.st.EraByRef(op.EraRef{Author: s.Author, Counter: s.Counter})
	if !ok {
		fx.t.Fatalf("op %d made no era", i)
	}
	return e
}

func (fx *forged) fact(i int) state.FID {
	s := fx.full.Ops[i]
	f, ok := fx.st.FactByRef(op.FactRef{Author: s.Author, Counter: s.Counter})
	if !ok {
		fx.t.Fatalf("op %d made no fact", i)
	}
	return f
}

func (fx *forged) insert(e Entry) {
	at := len(fx.src)
	for at > 0 && fx.src[at-1].Height > e.Height {
		at--
	}
	fx.src = slices.Insert(fx.src, at, e)
}

func (fx *forged) force(i, shift int) *forged {
	s := fx.full.Ops[i]
	tm, h := opgen.At(s.Time+shift), s.Height
	tx := s.Tx
	if shift > 0 {
		tm, h = min(tm, fx.T), fx.H
	} else {
		tx = fx.counted(s)
	}
	forceOp(fx.t, fx.st, tx, tm, true)
	fx.insert(Entry{Height: h, Time: tm, Tx: tx})
	return fx
}

func (fx *forged) counted(s opgen.Signed) []byte {
	if s.By == opgen.Root || s.Counter == 0 {
		return s.Tx
	}
	before, after := uint64(0), ^uint64(0)
	for _, e := range fx.src {
		o := decodeTx(fx.t, e.Tx).Op
		if o.Author != s.Author || o.Kind.IsRevoke() {
			continue
		}
		if e.Height <= s.Height {
			before = max(before, o.Counter)
		} else {
			after = min(after, o.Counter)
		}
	}
	if s.Counter > before && s.Counter < after {
		return s.Tx
	}
	if before+1 >= after {
		fx.t.Fatalf("force: no free Counter for op %d", s.ID)
	}
	o := decodeTx(fx.t, s.Tx).Op
	o.Counter = before + 1
	keys := []*opgen.Key{fx.full.Keys.Get(s.Key)}
	if s.Co != "" && (o.Kind == op.KindGrant || o.Kind == op.KindEnroll || o.Kind == op.KindPool) {
		keys = append(keys, fx.full.Keys.Get(s.Co))
	}
	return signedBy(&o, nil, keys...)
}

func (fx *forged) forceTx(tx []byte, use bool) *forged {
	forceOp(fx.t, fx.st, tx, fx.T, use)
	fx.insert(Entry{Height: fx.H, Time: fx.T, Tx: tx})
	fx.next()
	return fx
}

func (fx *forged) next() {
	fx.H++
	fx.T += opgen.Unit
}

func cmpU64(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (fx *forged) keep(i int) *forged {
	s := fx.full.Ops[i]
	fx.carried = append(fx.carried, Entry{Height: s.Height, Time: opgen.At(s.Time), Tx: s.Tx})
	return fx
}

func (fx *forged) carry(tx []byte) *forged {
	fx.carried = append(fx.carried, Entry{Height: fx.H, Time: fx.T, Tx: tx})
	fx.next()
	return fx
}

func (fx *forged) edit(f func(st *state.State)) *forged {
	f(fx.st)
	fx.st.Commit()
	return fx
}

func (fx *forged) drop(i int) *forged {
	fx.drops = append(fx.drops, fx.full.Ops[i].Tx)
	return fx
}

func (fx *forged) move(i, d int) *forged {
	fx.moves[i] = d
	return fx
}

func (fx *forged) snapshot(p *Params) ([]byte, Trust, error) {
	t := fx.t
	ni := netInput(t, fx.full)
	in := &Input{State: fx.st, Height: fx.H, Time: fx.T, AnchorsPrev: stateAnchors(t, fx.st), Genesis: ni.doc, Regenesis: ni.regens,
		Source: fx.src}
	f, err := Build(in, p)
	if err != nil {
		raw := &snapInput{doc: ni.doc, regens: ni.regens, bounds: Bounds{Height: fx.H, Time: fx.T}}
		for _, e := range fx.src {
			if root, _, perr := op.PeekRoot(e.Tx); perr == nil && root && control(decodeTx(t, e.Tx).Op.Kind) {
				raw.control = append(raw.control, e)
			} else {
				raw.entries = append(raw.entries, e)
			}
		}
		if f, err = raw.file(t, fx.st, p); err != nil {
			return nil, Trust{}, err
		}
	}
	s := &snap{in: in, file: f, b: f.Append(nil), trust: trustOf(&f, ni.doc)}
	if len(fx.drops) == 0 && len(fx.moves) == 0 && len(fx.carried) == 0 {
		return s.b, s.trust, nil
	}
	b, tr := s.withOps(t, p, func(es []Entry) []Entry {
		es = slices.DeleteFunc(es, func(e Entry) bool {
			return slices.ContainsFunc(fx.drops, func(tx []byte) bool { return slices.Equal(tx, e.Tx) })
		})
		for _, c := range fx.carried {
			if !slices.ContainsFunc(es, func(e Entry) bool { return slices.Equal(e.Tx, c.Tx) }) {
				es = append(es, c)
			}
		}
		slices.SortStableFunc(es, func(a, b Entry) int { return cmpU64(a.Height, b.Height) })
		for i, d := range fx.moves {
			for k := range es {
				if slices.Equal(es[k].Tx, fx.full.Ops[i].Tx) {
					es[k].Time = uint64(int64(es[k].Time) + int64(d)*int64(opgen.Unit))
				}
			}
		}
		return es
	})
	return b, tr, nil
}

func strangerSign(t testing.TB, o *op.Op, root bool, cosigners ...*opgen.Key) []byte {
	t.Helper()
	stranger := opgen.NewEd25519("stranger")
	msg := op.AppendSigned(nil, o)
	var rs []op.RootSig
	var sigs []*sig.Signature
	if root {
		s := stranger.Sign(msg)
		rs = []op.RootSig{{Index: 0, Sig: &s}}
	} else {
		s := stranger.Sign(msg)
		sigs = append(sigs, &s)
	}
	for _, k := range cosigners {
		s := k.Sign(msg)
		sigs = append(sigs, &s)
	}
	return op.AppendEnvelope(nil, o, rs, sigs)
}

func (fx *forged) fake(kind string) *forged {
	n, st := fx.full, fx.st
	c := st.Control()
	o := op.Op{ChainID: st.ChainID(), NotAfter: fx.T}
	t1 := opgen.NewEd25519("T1")
	switch kind {
	case "grant":
		o.Counter, o.Kind = c.RootCounter+1, op.KindGrant
		o.Body.Grant = op.Grant{Subject: t1.Pub, Label: []byte("b"), Caps: opgen.Caps(opgen.Admin("t2")), NodeLimit: 2, DeviceLimit: 2,
			FactLimit: 8, Term: fx.T + 4*opgen.Unit}
		return fx.forceTx(strangerSign(fx.t, &o, true, t1), true)
	case "allow":
		a := n.Keys.Get(n.SubjectKey("A"))
		k, _ := st.KeyByID(a.ID)
		o.Author, o.HasEra, o.Era, o.Counter, o.Kind = a.ID, true, opgen.EraRefOf(st, 0), st.Key(k).Counter+1, op.KindAssert
		o.Body.Assert.Fact = op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.PathTag, Path: opgen.Path("t1")},
			Destination: op.Tag{Kind: op.PathTag, Path: opgen.Path("t1")}, Ports: must1(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must1(op.NewPrefixes())}
		return fx.forceTx(strangerSign(fx.t, &o, false), true)
	}
	o.Counter, o.Kind = c.RootCounter+1, op.KindRootKeys
	o.Body.RootKeys = op.RootKeys{Keys: must1(op.NewPubKeys(t1.Pub)), Threshold: 1}
	return fx.forceTx(strangerSign(fx.t, &o, true, t1), true)
}

func closeAt(fx *forged, i, tick int) func(st *state.State) {
	e := fx.era(i)
	return func(st *state.State) { st.CloseEra(e, opgen.At(tick)) }
}

func without(drop ...int) func(i int) bool {
	return func(i int) bool { return !slices.Contains(drop, i) }
}

func TestVerifyModelTable(t *testing.T) {
	p := DefaultParams()
	type tc struct {
		name   string
		make   func(t testing.TB) *forged
		want   error
		quorum bool
	}
	fx := func(name string) func(t testing.TB) *forged {
		return func(t testing.TB) *forged { return newForged(t, scenario(t, name), nil) }
	}
	with := func(name string, f func(fx *forged) *forged) func(t testing.TB) *forged {
		return func(t testing.TB) *forged { return f(newForged(t, scenario(t, name), nil)) }
	}
	fork := func(name string, keep func(int) bool, f func(fx *forged) *forged) func(t testing.TB) *forged {
		return func(t testing.TB) *forged { return f(newForged(t, scenario(t, name), keep)) }
	}
	forceAll := func(ids ...int) func(fx *forged) *forged {
		return func(fx *forged) *forged {
			for _, i := range ids {
				fx.force(i, 0)
			}
			return fx
		}
	}
	cases := []tc{}
	for _, sc := range opgen.Scenarios {
		if sc.Name != "sOldChain" {
			cases = append(cases, tc{"honest " + sc.Name, fx(sc.Name), nil, true})
		}
	}
	cases = append(cases,
		tc{"honestAdoptSubjTest", func(t testing.TB) *forged {
			n := scenario(t, "sAdoptPre")
			n.Hon(opgen.Root, revokeSubj("B"))
			return newForged(t, n, nil)
		}, nil, true},
		tc{"honestOneAnchorTest", fx("sRevoked"), nil, false},
		tc{"hiddenRevokeTest", func(t testing.TB) *forged { return newForged(t, scenario(t, "sRevoked"), without(5)) }, nil, true},
		tc{"hiddenRevokeOneAnchorTest", func(t testing.TB) *forged { return newForged(t, scenario(t, "sRevoked"), without(5)) }, ErrHeader, false},
		tc{"fakeGrantTest", with("sNet", func(fx *forged) *forged { return fx.fake("grant") }), ErrOpSignature, true},
		tc{"extendNoOpTest", with("sNet", func(fx *forged) *forged {
			e := fx.era(1)
			return fx.edit(func(st *state.State) { st.ExtendEra(e, st.Era(e).Term+2*opgen.Unit) })
		}), ErrRecordOps, true},
		tc{"dropExtendTest", with("sExtended", func(fx *forged) *forged { return fx.drop(2) }), ErrRecordOps, true},
		tc{"issuerNoOpTest", with("sAdoptPre", func(fx *forged) *forged {
			x, b := fx.era(2), fx.era(1)
			return fx.edit(func(st *state.State) { st.AdoptEra(x, b, st.Era(b).Subject) })
		}), ErrRecordOps, true},
		tc{"basisNoOpTest", with("sNet", func(fx *forged) *forged {
			f, a := fx.fact(2), fx.era(0)
			return fx.edit(func(st *state.State) { st.AdoptFact(f, a, st.Era(a).Subject) })
		}), ErrRecordOps, true},
		tc{"keyNoOpTest", func(t testing.TB) *forged {
			return honestFork(t, func(n *opgen.Net) { sNetWith(opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 8))(n) }, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 8))
				n.Thief("A", 1, "T1", opgen.PGrant(0, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}, {Act: "rule", Area: "t1"}}, 2, 6))
				n.Hon("U", opgen.PEnroll(1, "", "n1"))
				n.Hon("U", opgen.PEnroll(1, "", "n2"))
				n.Hon("U", opgen.PAllow(1, "t1", "t1"))
				applied(t, n)
			})
		}, ErrOpRef, true},
		tc{"rootKeyNoOpTest", with("sNet", func(fx *forged) *forged {
			return fx.edit(func(st *state.State) {
				keys := must1(op.NewPubKeys(opgen.NewEd25519("T1").Pub))
				st.SetRootKeys(&keys, 1)
			})
		}), ErrControlEnd, true},
		tc{"adoptNotOrphanTest", fork("sAdopt", without(3, 4), func(fx *forged) *forged { return fx.force(4, 0) }), ErrOrphan, true},
		tc{"adoptNotOrphanUncloseTest", with("sAdopt", func(fx *forged) *forged {
			e := fx.era(0)
			return fx.edit(func(st *state.State) { st.CloseEra(e, 0) })
		}), ErrBinding, true},
		tc{"adoptOutOfWindowTest", with("sAdoptLate", forceAll(4)), ErrOrphan, true},
		tc{"hiddenRetireLimitTest", fork("sRetired", without(2, 3), func(fx *forged) *forged { return fx.force(3, 0) }), ErrLimitNow, true},
		tc{"oldRootKeyTest", with("sRootRotated", forceAll(1)), ErrOpSignature, true},
		tc{"personalTest", with("sPersonal", forceAll(4)), ErrOpRight, true},
		tc{"cosigTest", with("sCosig", forceAll(1)), ErrOpSignature, true},
		tc{"wideCapsTest", with("sWide", forceAll(1)), ErrOpRight, true},
		tc{"deadEraTest", with("sDead", forceAll(2)), ErrOpRight, true},
		tc{"termNowTest", with("sTermNow", forceAll(1, 2)), ErrOpRight, true},
		tc{"chainTest", with("sChain", forceAll(4)), ErrOpRight, true},
		tc{"deadExtendTest", with("sDeadExtend", forceAll(4)), ErrOpRight, true},
		tc{"fakeAllowTest", with("sNet", func(fx *forged) *forged { return fx.fake("allow") }), ErrOpSignature, true},
		tc{"extendOtherTest", with("sExtendOther", forceAll(2)), ErrOpRight, true},
		tc{"foreignEraTest", with("sForeign", forceAll(2)), ErrOpRight, true},
		tc{"areaTest", with("sArea", forceAll(1)), ErrOpRight, true},
		tc{"dupKeyTest", with("sDupKey", forceAll(2)), ErrState, true},
		tc{"outOfWindowTest", with("sNet", func(fx *forged) *forged { return fx.move(4, -1) }), ErrOpNotAfter, true},
		tc{"fakeRootKeysTest", with("sNet", func(fx *forged) *forged { return fx.fake("rootKeys") }), ErrControlSig, true},
		tc{"fiatPrevTest", with("sFiat", func(fx *forged) *forged { return fx.force(3, 0).edit(closeAt(fx, 1, 3)) }), ErrOrphan, true},
		tc{"fiatChainTest", with("sFiatChain", func(fx *forged) *forged { return fx.force(4, 0).edit(closeAt(fx, 1, 4)) }), ErrOrphan, true},
		tc{"fiatLateCloseTest", with("sFiat", func(fx *forged) *forged { return fx.force(3, 0).edit(closeAt(fx, 1, 4)) }), ErrOrphan, true},
		tc{"fiatTimeShiftTest", with("sAdoptLate", func(fx *forged) *forged { return fx.force(4, 0).edit(closeAt(fx, 0, 6)) }), ErrOrphan, true},
		tc{"fiatTimeShiftSubjTest", with("sAdoptLateSubj", func(fx *forged) *forged { return fx.force(4, 0).edit(closeAt(fx, 0, 6)) }), ErrOrphan, true},
		tc{"lateAdoptNoRevokeTest", with("sAdoptLate", forceAll(4)), ErrOrphan, true},
		tc{"missingGrantTest", with("sFiat2", func(fx *forged) *forged { return fx.force(4, 0).edit(closeAt(fx, 1, 3)).drop(1) }), ErrOpKey, true},
		tc{"missingGrantDoubleTest", with("sDoubleAdopt", func(fx *forged) *forged {
			return fx.force(4, 0).force(5, 0).edit(closeAt(fx, 0, 5)).drop(0)
		}), ErrOpKey, true},
		tc{"thiefRevokeTest", with("sThiefRevoke", forceAll(3, 4)), ErrOpRight, true},
		tc{"dropRevokeTest", with("sAdopt", func(fx *forged) *forged { return fx.drop(3) }), ErrOrphan, true},
		tc{"prevExtendDroppedTest", with("sPrevExtended", func(fx *forged) *forged { return fx.drop(1) }), ErrRecordOps, true},
		tc{"deadKeyTest", with("sDeadKey", forceAll(2)), ErrState, true},
		tc{"subjUncloseTest", with("sAdoptSubj", func(fx *forged) *forged {
			e := fx.era(0)
			return fx.edit(func(st *state.State) { st.CloseEra(e, 0) })
		}), ErrBinding, true},
		tc{"revokeBeforeGrantTest", with("sEarlyRevoke", forceAll(1, 4)), ErrOpRight, true},
		tc{"invalidCreateTest", with("sInvalidCreate", forceAll(2, 4)), ErrOpRight, true},
		tc{"midAdoptTest", with("sMidAdopt", forceAll(3, 5)), ErrOrphan, true},
		tc{"twoAdoptsNoFirstRevokeTest", with("sTwoAdopts", func(fx *forged) *forged { return fx.drop(3) }), ErrOrphan, true},
		tc{"prevWideTest", with("sPrevWide", forceAll(2, 3, 5)), ErrOpRight, true},
		tc{"liveKeyReusedTest", with("sLiveKey", forceAll(3)), ErrState, true},
		tc{"dupKeyGoneTest", with("sDupKeyGone", forceAll(3)), ErrChunk, true},
		tc{"replayTest", with("sNet", func(fx *forged) *forged { return fx.force(4, 1) }), ErrState, true},
		tc{"forgedOneAnchorTest", with("sNet", func(fx *forged) *forged {
			e := fx.era(1)
			return fx.edit(func(st *state.State) { st.ExtendEra(e, st.Era(e).Term+2*opgen.Unit) })
		}), ErrHeader, false},
		tc{"seedMidRejectedTest", with("seedMid", forceAll(3, 5)), ErrOrphan, true},
		tc{"seedWideRejectedTest", with("seedWide", forceAll(2, 3, 5)), ErrOpRight, true},
		tc{"seedFiatRejectedTest", with("seedFiat", func(fx *forged) *forged { return fx.force(3, 0).edit(closeAt(fx, 1, 3)) }), ErrOrphan, true},
		tc{"shortExtendTest", with("sShortExtend", forceAll(1)), ErrOpRight, true},
		tc{"missingRevokeTest", with("sMissing", forceAll(2)), ErrOpRef, true},
		tc{"missingExtendTest", with("sMissing", forceAll(3)), ErrOpRef, true},
		tc{"ghostEraTest", with("sGhostEra", forceAll(4)), ErrOpRef, true},
		tc{"eraRevokeSubjTest", with("sEraRevokeSubj", forceAll(2)), ErrOpRight, true},
		tc{"revokeTwiceTest", with("sRevokeReorder", forceAll(3)), ErrOpDuplicate, true},
	)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := c.make(t)
			b, tr, err := fx.snapshot(&p)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			if !c.quorum {
				tr.AppHash = fx.app
			}
			_, err = Verify(b, &tr, &p)
			switch {
			case c.want == nil && err != nil:
				t.Fatalf("refused: %v", err)
			case c.want != nil && !errors.Is(err, c.want):
				t.Fatalf("%v, want %v", err, c.want)
			}
		})
	}
}

func revokeSubj(s string) opgen.P {
	p := opgen.PX("revokeSubj", opgen.NoEra, 0)
	p.Subj = s
	return p
}

func (fx *forged) craft(by string, era state.EID, kind op.Kind, body func(b *op.Body), cosigners ...*opgen.Key) []byte {
	if by == opgen.Root {
		return fx.craftBy(nil, era, kind, body, cosigners...)
	}
	return fx.craftBy(fx.full.Keys.Get(fx.full.SubjectKey(by)), era, kind, body, cosigners...)
}

func (fx *forged) craftBy(key *opgen.Key, era state.EID, kind op.Kind, body func(b *op.Body), cosigners ...*opgen.Key) []byte {
	n, st := fx.full, fx.st
	o := op.Op{ChainID: st.ChainID(), NotAfter: fx.T, Kind: kind}
	var root []*opgen.Key
	var keys []*opgen.Key
	if key == nil {
		root = []*opgen.Key{n.Keys.Get(n.RootKey())}
		o.Counter = st.Control().RootCounter + 1
	} else {
		k, _ := st.KeyByID(key.ID)
		o.Author, o.Counter = key.ID, st.Key(k).Counter+1
		keys = []*opgen.Key{key}
	}
	if kind.IsRevoke() {
		o.Counter = 0
	}
	if era != state.NoEra {
		o.HasEra, o.Era = true, opgen.EraRefOf(st, era)
	}
	body(&o.Body)
	return signedBy(&o, root, append(keys, cosigners...)...)
}

func honestFork(t testing.TB, honest, fork func(n *opgen.Net)) *forged {
	t.Helper()
	h, f := opgen.NewNet(), opgen.NewNet()
	honest(h)
	fork(f)
	fx := newForged(t, h, nil)
	fx.st = f.S
	return fx
}

func sNetWith(grantA opgen.P) func(n *opgen.Net) {
	return func(n *opgen.Net) {
		n.Hon(opgen.Root, grantA)
		n.Hon("A", opgen.PGrant(0, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}, {Act: "rule", Area: "t1"}}, 2, 6))
		n.Hon("U", opgen.PEnroll(1, "", "n1"))
		n.Hon("U", opgen.PEnroll(1, "", "n2"))
		n.Hon("U", opgen.PAllow(1, "t1", "t1"))
	}
}

func applied(t testing.TB, n *opgen.Net) {
	t.Helper()
	for i := range n.Ops {
		if !n.Ops[i].Applied() {
			t.Fatalf("op %d refused: %v", i, n.Ops[i].Err)
		}
	}
}

func TestVerifyRightsGo(t *testing.T) {
	p := DefaultParams()
	admin := opgen.Admin("t1")
	type tc struct {
		name string
		make func(t testing.TB) *forged
		want error
	}
	cases := []tc{
		{"an era without a carried Grant", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sNet"), nil)
			tx := fx.craft(opgen.Root, state.NoEra, op.KindGrant, func(b *op.Body) {
				b.Grant = op.Grant{Subject: opgen.NewEd25519("ghost").Pub, Label: []byte("ghost"), Caps: opgen.Caps(admin), NodeLimit: 1,
					DeviceLimit: 1, FactLimit: 1, Term: fx.T + 9*opgen.Unit}
			}, opgen.NewEd25519("ghost"))
			fx.forceTx(tx, true)
			fx.drops = append(fx.drops, tx)
			return fx
		}, ErrRecordOps},
		{"a fact without a carried creation", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sNet"), nil)
			tx := fx.craft("U", 1, op.KindAssert, func(b *op.Body) {
				b.Assert.Fact = op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.PathTag, Path: opgen.Path("t1")},
					Destination: op.Tag{Kind: op.PathTag, Path: opgen.Path("t1", "x")},
					Ports:       must1(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 80, High: 80})), Prefixes: must1(op.NewPrefixes())}
			})
			fx.forceTx(tx, true)
			fx.drops = append(fx.drops, tx)
			return fx
		}, ErrRecordOps},
		{"capsNoOpTest: wider caps than the carried Grant", func(t testing.TB) *forged {
			return honestFork(t, sNetWith(opgen.PGrant(opgen.NoEra, "A", admin, 2, 8)),
				sNetWith(opgen.PGrant(opgen.NoEra, "A", append(opgen.Admin("t1"), opgen.Admin("t2")...), 2, 8)))
		}, ErrRecordOps},
		{"limNoOpTest: higher limits than the carried Grant", func(t testing.TB) *forged {
			return honestFork(t, sNetWith(opgen.PGrant(opgen.NoEra, "A", admin, 2, 8)), sNetWith(opgen.PGrant(opgen.NoEra, "A", admin, 3, 8)))
		}, ErrRecordOps},
		{"an era of another subject than its carried Grant", func(t testing.TB) *forged {
			base := func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 8))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "U", admin, 2, 8))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 8))
			}
			return honestFork(t, func(n *opgen.Net) { base(n); n.Hon("A", opgen.PGrant(0, "U", admin, 1, 6)) },
				func(n *opgen.Net) { base(n); n.Hon("A", opgen.PGrant(0, "B", admin, 1, 6)) })
		}, ErrRecordOps},
		{"a Grant to its own author", func(t testing.TB) *forged {
			n := scenario(t, "sNet")
			n.Hon("A", opgen.PGrant(0, "A", opgen.Admin("t1"), 1, 6))
			return newForged(t, n, nil).force(len(n.Ops)-1, 0)
		}, ErrOpRight},
	}
	for _, c := range cases {
		fx := c.make(t)
		b, tr, err := fx.snapshot(&p)
		if err != nil {
			t.Errorf("%s: build: %v", c.name, err)
			continue
		}
		if _, err := Verify(b, &tr, &p); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func netOf(t testing.TB, steps func(n *opgen.Net)) *opgen.Net {
	t.Helper()
	n := opgen.NewNet()
	steps(n)
	return n
}

func grantBody(subject *opgen.Key, label string, caps []opgen.Cap, lim uint32, term uint64) func(b *op.Body) {
	return func(b *op.Body) {
		var l []byte
		if label != "" {
			l = []byte(label)
		}
		b.Grant = op.Grant{Subject: subject.Pub, Label: l, Caps: opgen.Caps(caps), NodeLimit: lim, DeviceLimit: lim, FactLimit: 8,
			Term: term}
	}
}

func enrollBody(node string, area string, edit func(e *op.Enroll)) func(b *op.Body) {
	return func(b *op.Body) {
		b.Enroll = op.Enroll{Node: opgen.NewEd25519("go/" + node).Pub, WireGuard: [op.WireGuardKeySize]byte(opgen.NewEd25519("wg/go/" + node).Pub.Bytes),
			Name: []byte(node), Tags: must1(op.NewPaths()), Owner: op.Owner{Area: opgen.Path(area)}}
		if edit != nil {
			edit(&b.Enroll)
		}
	}
}

func nodeKey(node string) *opgen.Key {
	return opgen.NewEd25519("go/" + node)
}

func allowBody(src, dst string) func(b *op.Body) {
	return func(b *op.Body) {
		b.Assert.Fact = op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.PathTag, Path: opgen.Path(src)},
			Destination: op.Tag{Kind: op.PathTag, Path: opgen.Path(dst)},
			Ports:       must1(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must1(op.NewPrefixes())}
	}
}

func eraByOp(t testing.TB, st *state.State, s opgen.Signed) state.EID {
	t.Helper()
	e, ok := st.EraByRef(op.EraRef{Author: s.Author, Counter: s.Counter})
	if !ok {
		t.Fatal("no era for the op")
	}
	return e
}

func factByOp(t testing.TB, st *state.State, s opgen.Signed) state.FID {
	t.Helper()
	f, ok := st.FactByRef(op.FactRef{Author: s.Author, Counter: s.Counter})
	if !ok {
		t.Fatal("no fact for the op")
	}
	return f
}

func swapCraft(t testing.TB, base func() *forged, craft func(fx *forged, variant bool) []byte) *forged {
	t.Helper()
	h, f := base(), base()
	tx := craft(h, false)
	craft(f, true)
	at := slices.IndexFunc(h.src, func(e Entry) bool { return slices.Equal(e.Tx, tx) })
	mine := h.src[at]
	h.st = f.st
	h.src = slices.Clone(f.src)
	if h.src[at].Height != mine.Height {
		t.Fatal("swap: heights differ")
	}
	h.src[at] = mine
	h.H, h.T = f.H, f.T
	return h
}

func TestVerifyRightsGoMore(t *testing.T) {
	p := DefaultParams()
	admin := opgen.Admin("t1")
	wide := append(opgen.Admin("t1"), opgen.Admin("t2")...)
	wide = append(wide, opgen.Cap{Act: "route", Area: "t1"})
	sNetFx := func() *forged { return newForged(t, scenario(t, "sNet"), nil) }
	sPoolFx := func() *forged { return newForged(t, scenario(t, "sPool"), nil) }
	type tc struct {
		name string
		make func(t testing.TB) *forged
		want error
	}
	cases := []tc{
		{"Adopt of a revoked subject's era with the close hidden", func(t testing.TB) *forged {
			n := scenario(t, "sAdoptPre")
			n.Hon(opgen.Root, revokeSubj("U"))
			fx := newForged(t, n, nil)
			u := eraByOp(t, fx.st, n.Ops[2])
			fx.edit(func(st *state.State) { st.CloseEra(u, 0) }).drop(4)
			b := eraByOp(t, fx.st, n.Ops[1])
			return fx.forceTx(fx.craft("B", b, op.KindAdopt, func(body *op.Body) {
				body.Adopt = op.Adopt{Eras: refs(opgen.EraRefOf(fx.st, u)), Facts: noFacts()}
			}), true)
		}, ErrOpRight},
		{"a Grant under an era that was not root-issued then", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 3, 10))
				n.Hon("A", opgen.PGrant(0, "U", admin, 2, 9))
				n.Hon("U", opgen.PGrant(1, "B", []opgen.Cap{{Act: "enroll", Area: "t1"}}, 1, 8))
				n.Hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, 0))
				n.Hon(opgen.Root, opgen.PX("adoptEra", opgen.NoEra, 1))
			})
			return newForged(t, n, nil).force(2, 0)
		}, ErrOpRight},
		{"an Adopt under a dead issuer of the former basis", func(t testing.TB) *forged {
			return newForged(t, netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
				n.Hon("B", opgen.PGrant(1, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}}, 1, 9))
				n.Hon("U", opgen.PEnroll(2, "", "n1"))
				n.Hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, 1))
				n.Hon("A", opgen.PX("adoptFact", 0, 3))
				applied(t, n)
			}), nil)
		}, nil},
		{"an Adopt of an era whose own term has ended", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
				n.Hon("A", opgen.PGrant(0, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}}, 1, 3))
				n.Hon("U", opgen.PEnroll(2, "", "n1"))
				n.Hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, 0))
				n.Hon("B", opgen.PX("adoptEra", 1, 2))
			})
			return newForged(t, n, nil).force(5, 0)
		}, ErrOrphan},
		{"an Extend by the root of an era already dead", func(t testing.TB) *forged {
			return newForged(t, scenario(t, "sTermNow"), nil).force(2, 0)
		}, ErrOpRight},
		{"an Extend under another subject's era", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
				n.Hon("A", opgen.PGrant(0, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}}, 1, 6))
			})
			fx := newForged(t, n, nil)
			a, u := eraByOp(t, fx.st, n.Ops[0]), eraByOp(t, fx.st, n.Ops[2])
			return fx.forceTx(fx.craft("B", a, op.KindExtend, func(body *op.Body) {
				body.Extend = op.Extend{Era: opgen.EraRefOf(fx.st, u), Term: fx.T + 9*opgen.Unit}
			}), true)
		}, ErrOpRight},
		{"a node other than its carried Enroll", func(t testing.TB) *forged {
			return swapCraft(t, sNetFx, func(fx *forged, v bool) []byte {
				name := "go1"
				if v {
					name = "go2"
				}
				tx := fx.craft("U", eraByOp(t, fx.st, fx.full.Ops[1]), op.KindEnroll, enrollBody("n9", "t1", func(e *op.Enroll) { e.Name = []byte(name) }), nodeKey("n9"))
				fx.forceTx(tx, true)
				return tx
			})
		}, ErrRecordOps},
		{"a tag other than its carried Enroll", func(t testing.TB) *forged {
			return swapCraft(t, sNetFx, func(fx *forged, v bool) []byte {
				tag := "a"
				if v {
					tag = "b"
				}
				tx := fx.craft("U", eraByOp(t, fx.st, fx.full.Ops[1]), op.KindEnroll, enrollBody("n9", "t1", func(e *op.Enroll) {
					e.Tags = must1(op.NewPaths(opgen.Path("t1", tag)))
				}), nodeKey("n9"))
				fx.forceTx(tx, true)
				return tx
			})
		}, ErrRecordOps},
		{"a pool other than its carried Pool", func(t testing.TB) *forged {
			return swapCraft(t, sPoolFx, func(fx *forged, v bool) []byte {
				area := "t1"
				if v {
					area = "t2"
				}
				k := nodeKey("p9")
				tx := fx.craft("A", 0, op.KindPool, func(b *op.Body) {
					b.Pool = op.Pool{Key: k.Pub, Tags: must1(op.NewPaths()), Owner: opgen.Path(area), MemberLimit: 1}
				}, k)
				fx.forceTx(tx, true)
				return tx
			})
		}, ErrRecordOps},
		{"an allow other than its carried Assert", func(t testing.TB) *forged {
			return swapCraft(t, sPoolFx, func(fx *forged, v bool) []byte {
				src, dst := "t1", "t2"
				if v {
					src, dst = "t2", "t1"
				}
				tx := fx.craft("A", 0, op.KindAssert, allowBody(src, dst))
				fx.forceTx(tx, true)
				return tx
			})
		}, ErrRecordOps},
		{"a personal device enrolled for another subject", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sNet"), nil)
			u := fx.full.Keys.Get(fx.full.SubjectKey("U"))
			return fx.forceTx(fx.craft("A", 0, op.KindEnroll, enrollBody("n7", "t1", func(e *op.Enroll) {
				e.Owner = op.Owner{Personal: true, Subject: u.ID}
			}), nodeKey("n7")), true)
		}, ErrOpRight},
		{"a node with an IPv4 outside the network", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sNet"), nil)
			return fx.forceTx(fx.craft("A", 0, op.KindEnroll, enrollBody("n7", "t1", func(e *op.Enroll) {
				e.HasIPv4, e.IPv4 = true, [4]byte{1, 2, 3, 4}
			}), nodeKey("n7")), true)
		}, ErrOpRight},
		{"a Pool without the pool right", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sNet"), nil)
			k := nodeKey("p7")
			return fx.forceTx(fx.craft("U", eraByOp(t, fx.st, fx.full.Ops[1]), op.KindPool, func(b *op.Body) {
				b.Pool = op.Pool{Key: k.Pub, Tags: must1(op.NewPaths()), Owner: opgen.Path("t1"), MemberLimit: 1}
			}, k), true)
		}, ErrOpRight},
		{"a tag on a node gone before it", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 3, 10))
				n.Hon("A", opgen.PEnroll(0, "", "n1"))
				n.Hon("A", opgen.PEnroll(0, "", "n2"))
				n.Hon("A", opgen.PX("retire", 0, 1))
			})
			fx := newForged(t, n, nil)
			return fx.forceTx(fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
				b.Assert.Fact = op.Fact{Kind: op.FactTag, Node: op.FactRef{Author: n.Ops[1].Author, Counter: n.Ops[1].Counter}, Tag: opgen.Path("t1", "x")}
			}), true)
		}, ErrOpRight},
		{"a route into a reserved prefix", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", wide, 3, 10))
				n.Hon("A", opgen.PEnroll(0, "", "n1"))
			})
			fx := newForged(t, n, nil)
			pre := op.Prefix{Size: 16, Bits: 64}
			ula := fx.st.Params().NetworkPrefix
			copy(pre.Addr[:], ula[:])
			return fx.forceTx(fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
				b.Assert.Fact = op.Fact{Kind: op.FactRoute, Node: op.FactRef{Author: n.Ops[1].Author, Counter: n.Ops[1].Counter},
					Prefixes: must1(op.NewPrefixes(pre))}
			}), true)
		}, ErrOpRight},
		{"an Adopt of a fact without the right to it", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", []opgen.Cap{{Act: "rule", Area: "t1"}}, 2, 10))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
				n.Hon("B", opgen.PGrant(1, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}}, 1, 9))
				n.Hon("U", opgen.PEnroll(2, "", "n1"))
				n.Hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, 1))
				n.Hon("A", opgen.PX("adoptFact", 0, 3))
			})
			return newForged(t, n, nil).force(5, 0)
		}, ErrOpRight},
		{"a RevokeEra by an issuer whose own era is dead", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
				n.Hon("A", opgen.PGrant(0, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}}, 1, 9))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
				n.Hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, 0))
			})
			fx := newForged(t, n, nil)
			u := eraByOp(t, fx.st, n.Ops[1])
			tx := fx.craft("A", 0, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: opgen.EraRefOf(fx.st, u)} })
			forceOp(t, fx.st, tx, fx.T, true)
			return fx.keep(0).keep(1).carry(tx)
		}, ErrOpRight},
		{"an Adopt whose death proof is a RevokeEra under another subject's era", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
				n.Hon("A", opgen.PGrant(0, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}}, 1, 9))
				n.Hon("U", opgen.PEnroll(2, "", "n1"))
				applied(t, n)
			})
			fx := newForged(t, n, nil)
			a, b, u := eraByOp(t, fx.st, n.Ops[0]), eraByOp(t, fx.st, n.Ops[1]), eraByOp(t, fx.st, n.Ops[2])
			fx.forceTx(fx.craft("B", a, op.KindRevokeEra, func(body *op.Body) { body.RevokeEra = op.RevokeEra{Era: opgen.EraRefOf(fx.st, u)} }), true)
			return fx.forceTx(fx.craft("B", b, op.KindAdopt, func(body *op.Body) {
				body.Adopt = op.Adopt{Eras: refs(), Facts: factRefs(op.FactRef{Author: n.Ops[3].Author, Counter: n.Ops[3].Counter})}
			}), true)
		}, ErrOpRight},
		{"a RevokeEra by an era only the unchecked record's field names as its issuer", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
				n.Hon("A", opgen.PGrant(0, "U", []opgen.Cap{{Act: "rule", Area: "t1"}}, 1, 9))
				n.Hon("A", opgen.PGrant(0, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}}, 1, 9))
				applied(t, n)
			})
			fx := newForged(t, n, nil)
			b, u := eraByOp(t, fx.st, n.Ops[1]), eraByOp(t, fx.st, n.Ops[3])
			fx.edit(func(st *state.State) { st.AdoptEra(u, b, st.Era(b).Subject) })
			tx := fx.craft("B", b, op.KindRevokeEra, func(body *op.Body) { body.RevokeEra = op.RevokeEra{Era: opgen.EraRefOf(fx.st, u)} })
			forceOp(t, fx.st, tx, fx.T, true)
			return fx.keep(3).carry(tx)
		}, ErrOpRight},
		{"a subject's RevokeEra of its era carried without the era's Grant", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
				n.Hon("A", opgen.PGrant(0, "U", []opgen.Cap{{Act: "enroll", Area: "t1"}}, 1, 9))
				n.Hon("A", opgen.PGrant(0, "U", []opgen.Cap{{Act: "rule", Area: "t1"}}, 1, 9))
				n.Hon("U", opgen.PX("revokeEra", opgen.NoEra, 2))
				applied(t, n)
			})
			return newForged(t, n, nil).keep(3)
		}, ErrOpRight},
		{"a RevokeSubject by a stranger subject", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sNet"), nil)
			u := fx.full.Keys.Get(fx.full.SubjectKey("U"))
			tx := fx.craft("A", state.NoEra, op.KindRevokeSubject, func(b *op.Body) { b.RevokeSubject = op.RevokeSubject{Subject: u.ID} })
			forceOp(t, fx.st, tx, fx.T, true)
			return fx.carry(tx)
		}, ErrOpRight},
		{"a carried RevokeSubject the state does not reflect", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "U", admin, 1, 1))
				n.Tick()
				n.Tick()
			})
			fx := newForged(t, n, nil)
			u := n.Keys.Get(n.SubjectKey("U"))
			return fx.carry(fx.craft(opgen.Root, state.NoEra, op.KindRevokeSubject, func(b *op.Body) { b.RevokeSubject = op.RevokeSubject{Subject: u.ID} }))
		}, ErrBinding},
		{"an era closed after H", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sNet"), nil)
			e := fx.era(1)
			return fx.edit(func(st *state.State) { st.CloseEra(e, fx.T+opgen.Unit) })
		}, ErrNarrow},
		{"a fact gone after H", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sNet"), nil)
			f := fx.fact(2)
			return fx.edit(func(st *state.State) { st.Retract(f, fx.T+opgen.Unit) })
		}, ErrNarrow},
		{"a subject revoked after H", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sDeadOld"), nil)
			u := fx.st.Era(fx.era(1)).Subject
			return fx.edit(func(st *state.State) { st.RevokeSubject(u, fx.T+opgen.Unit) })
		}, ErrNarrow},
		{"a key Counter below the carried ones", func(t testing.TB) *forged {
			fx := newForged(t, scenario(t, "sExtended"), nil)
			a, _ := fx.st.KeyByID(fx.full.Keys.Get(fx.full.SubjectKey("A")).ID)
			return fx.edit(func(st *state.State) { st.Touch(a, 1, fx.T, false) })
		}, ErrNarrow},
		{"two nodes holding one name", func(t testing.TB) *forged {
			fx := newForged(t, netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 3, 10))
				n.Hon("A", opgen.PEnroll(0, "", "n1"))
			}), nil)
			return fx.forceTx(fx.craft("A", 0, op.KindEnroll, enrollBody("n6", "t1", func(e *op.Enroll) {
				e.Name = []byte("n1")
			}), nodeKey("n6")), true)
		}, ErrUniqueNow},
		{"a route with DNS addresses", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", wide, 3, 10))
				n.Hon("A", opgen.PEnroll(0, "", "n1"))
				applied(t, n)
			})
			fx := newForged(t, n, nil)
			pre := op.Prefix{Size: 4, Bits: 24, Addr: [16]byte{10, 15, 12}}
			dns := op.Address{Size: 4, Addr: [16]byte{10, 15, 12, 100}}
			return fx.forceTx(fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
				b.Assert.Fact = op.Fact{Kind: op.FactRoute, Node: op.FactRef{Author: n.Ops[1].Author, Counter: n.Ops[1].Counter},
					Prefixes: must1(op.NewPrefixes(pre)), DNS: must1(op.NewAddresses(dns))}
			}), true)
		}, nil},
		{"an adopted node created under an era wider than its carried Grant", func(t testing.TB) *forged {
			narrow := netOf(t, func(n *opgen.Net) { n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10)) })
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", append(opgen.Admin("t1"), opgen.Admin("t2")...), 2, 10))
				n.Hon("A", func() opgen.P { p := opgen.PEnroll(0, "", "n1"); p.Area = "t2"; return p }())
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", append(opgen.Admin("t1"), opgen.Admin("t2")...), 2, 10))
				n.Hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, 0))
				n.Hon("B", opgen.PX("adoptFact", 2, 1))
				applied(t, n)
			})
			fx := newForged(t, n, nil)
			fx.src[0].Tx = narrow.Ops[0].Tx
			return fx
		}, ErrRecordOps},
	}
	for _, c := range cases {
		fx := c.make(t)
		b, tr, err := fx.snapshot(&p)
		if err != nil {
			t.Errorf("%s: build: %v", c.name, err)
			continue
		}
		_, err = Verify(b, &tr, &p)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestVerifyRightsNoAllocs(t *testing.T) {
	p := DefaultParams()
	for _, mode := range []opgen.Mode{opgen.Growth, opgen.Churn} {
		s := honestSnap(t, loadBuildInput(t, mode, 500, 5000), &p)
		v, err := NewVerifier(&p)
		if err != nil {
			t.Fatal(err)
		}
		r, err := v.Verify(s.b, &s.trust)
		if err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(3, func() {
			if err := v.rights(r.State, r.Manifest.Time); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("mode %d: %v allocations per rights pass", mode, allocs)
		}
	}
}

func rootFork(t testing.TB, n *opgen.Net, root string) *state.State {
	t.Helper()
	st, err := state.New(&state.Genesis{ChainID: opgen.GenesisChainID(), Params: n.S.Params(), RootKeys: []op.PubKey{n.Keys.Get(root).Pub},
		Threshold: 1, Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: n.Keys.Get("f1").Pub}}})
	if err != nil {
		t.Fatal(err)
	}
	st.Commit()
	g, rk := n.Ops[0], n.Ops[1]
	forceOp(t, st, g.Tx, opgen.At(g.Time), true)
	st.Touch(state.NoKey, rk.Counter, opgen.At(rk.Time), false)
	st.Commit()
	return st
}

func TestVerifyFormerRootKey(t *testing.T) {
	p := DefaultParams()
	rotated := func(t testing.TB) *opgen.Net {
		return netOf(t, func(n *opgen.Net) {
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 9))
			n.Hon(opgen.Root, opgen.PK("rootKeys"))
			applied(t, n)
		})
	}
	enrollWith := func(fx *forged, key *opgen.Key) []byte {
		return fx.craft("A", fx.era(0), op.KindEnroll, enrollBody("n5", "t1", func(e *op.Enroll) { e.Node = key.Pub }), key)
	}
	cases := []struct {
		name string
		make func(t testing.TB) *forged
		want error
	}{
		{"the genesis root key held by a node, its root record left out", func(t testing.TB) *forged {
			n := rotated(t)
			fx := newForged(t, n, nil)
			fx.st = rootFork(t, n, "r2")
			return fx.forceTx(enrollWith(fx, n.Keys.Get("r1")), true)
		}, ErrGenesisDoc},
		{"a key a RootKeys named and a later RootKeys replaced, held by a node", func(t testing.TB) *forged {
			n := rotated(t)
			fx := newForged(t, n, nil)
			fx.st = rootFork(t, n, "r1")
			t9 := opgen.NewEd25519("go/T9")
			fx.forceTx(fx.craft(opgen.Root, state.NoEra, op.KindRootKeys, func(b *op.Body) {
				b.RootKeys = op.RootKeys{Keys: must1(op.NewPubKeys(t9.Pub)), Threshold: 1}
			}, t9), true)
			return fx.forceTx(enrollWith(fx, n.Keys.Get("r2")), true)
		}, ErrOpKey},
		{"a live root key held by a node, its root record left out", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) {
				n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 9))
				applied(t, n)
			})
			fx := newForged(t, n, nil)
			st, err := state.New(&state.Genesis{ChainID: opgen.GenesisChainID(), Params: n.S.Params(), RootKeys: []op.PubKey{opgen.NewEd25519("go/T8").Pub},
				Threshold: 1, Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: n.Keys.Get("f1").Pub}}})
			if err != nil {
				t.Fatal(err)
			}
			st.Commit()
			forceOp(t, st, n.Ops[0].Tx, opgen.At(n.Ops[0].Time), true)
			fx.st = st
			return fx.forceTx(enrollWith(fx, n.Keys.Get("r1")), true)
		}, ErrGenesisDoc},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := c.make(t)
			b, tr, err := fx.snapshot(&p)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			_, err = Verify(b, &tr, &p)
			if !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
		})
	}
}

func TestVerifyReplace(t *testing.T) {
	p := DefaultParams()
	admin := opgen.Admin("t1")
	chain := func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 3, 10))
		n.Hon("A", opgen.PEnroll(0, "", "n1"))
		n.Hon("A", opgen.PReplace(0, "n2", 1))
		n.Hon("A", opgen.PReplace(0, "n5", 2))
	}
	stolen := func(t testing.TB, keep bool) *forged {
		honest := netOf(t, func(n *opgen.Net) {
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 3, 10))
			n.Hon("A", opgen.PEnroll(0, "", "n1"))
			n.Hon("A", opgen.PReplace(0, "n2", 1))
			applied(t, n)
		})
		fork := netOf(t, func(n *opgen.Net) {
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 3, 10))
			n.Hon("A", opgen.PEnroll(0, "", "n6"))
			n.Hon("A", opgen.PReplace(0, "n2", 1))
			n.Hon("A", opgen.PEnroll(0, "", "n1"))
			applied(t, n)
		})
		fx := newForged(t, fork, nil)
		if keep {
			fx.src[1].Tx = honest.Ops[1].Tx
		} else {
			fx.src = slices.Delete(fx.src, 1, 2)
		}
		return fx
	}
	beside := func(t testing.TB, transfer bool) *forged {
		n := netOf(t, func(n *opgen.Net) {
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 3, 10))
			n.Hon("A", opgen.PEnroll(0, "", "n1"))
			applied(t, n)
		})
		fx := newForged(t, n, nil)
		old := op.FactRef{Author: n.Ops[1].Author, Counter: n.Ops[1].Counter}
		signers := []*opgen.Key{nodeKey("n2")}
		if transfer {
			signers = append(signers, n.Keys.Get("n1"))
		}
		return fx.forceTx(fx.craft("A", fx.era(0), op.KindEnroll, enrollBody("n2", "t1", func(e *op.Enroll) {
			e.HasReplace, e.Replace = true, op.Replace{Node: old, Transfer: transfer}
			if transfer {
				e.Name = []byte("n1")
			}
		}), signers...), true)
	}
	cases := []struct {
		name    string
		make    func(t testing.TB) *forged
		want    error
		carried int
	}{
		{"an honest replace chain of two carries no replaced node's Enroll", func(t testing.TB) *forged {
			n := netOf(t, func(n *opgen.Net) { chain(n); applied(t, n) })
			return newForged(t, n, nil)
		}, nil, 2},
		{"a replaced node shown in force, the replacing Enroll left out", func(t testing.TB) *forged {
			return newForged(t, netOf(t, func(n *opgen.Net) { chain(n); applied(t, n) }), without(2, 3))
		}, nil, 2},
		{"a replaced node shown in force beside its carried replacing Enroll", func(t testing.TB) *forged { return beside(t, false) }, nil, 3},
		{"a replaced node shown in force beside a replacing Enroll that took over its name", func(t testing.TB) *forged {
			return beside(t, true)
		}, ErrUniqueNow, 0},
		{"a replaced node's key introduced again, its Enroll left out", func(t testing.TB) *forged { return stolen(t, false) }, nil, 3},
		{"a replaced node's key introduced again, its Enroll carried", func(t testing.TB) *forged { return stolen(t, true) }, ErrOpKey, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := c.make(t)
			b, tr, err := fx.snapshot(&p)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			r, err := Verify(b, &tr, &p)
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
			if c.want == nil && r.Report.Ops != c.carried {
				t.Fatalf("carried %d ops, want %d", r.Report.Ops, c.carried)
			}
		})
	}
}

func TestVerifyFakeAnchorSet(t *testing.T) {
	p := DefaultParams()
	for _, c := range []struct {
		name   string
		signer *opgen.Key
		want   error
	}{
		{"an AnchorSet signed by the root", nil, nil},
		{"fakeAnchorSetTest: an AnchorSet signed by a stranger", opgen.NewEd25519("stranger"), ErrControlSig},
	} {
		t.Run(c.name, func(t *testing.T) {
			an := newAnchorNet(t)
			t1, t2 := opgen.Start+10, opgen.Start+20
			g := an.grant(t, "a", t1)
			an.replay(t, t1, g)
			signer := an.root
			if c.signer != nil {
				signer = c.signer
			}
			fresh := opgen.NewEd25519("anchors/newj")
			an.counter++
			o := op.Op{ChainID: an.chainID, Counter: an.counter, NotAfter: t2 + 60, Kind: op.KindAnchorSet}
			o.Body.AnchorSet = op.AnchorSet{Remove: mustV(op.NewValidators()), Add: mustA(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{9}, Freshness: fresh.Pub}))}
			tx := signRoot(t, signer, &o, fresh)
			forceOp(t, an.st, tx, t2, true)
			an.in.entries = []Entry{{Height: 1, Time: t1, Tx: g}}
			an.in.control = []Entry{{Height: 2, Time: t2, Tx: tx}}
			an.in.bounds = Bounds{Height: 3, Time: t2 + 10}
			f, err := an.in.file(t, an.st, &p)
			if err != nil {
				t.Fatal(err)
			}
			tr := trustOf(&f, an.in.doc)
			_, err = Verify(f.Append(nil), &tr, &p)
			if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
				t.Fatalf("%v, want %v", err, c.want)
			}
		})
	}
}
