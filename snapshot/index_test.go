package snapshot

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func genesisDoc(t testing.TB, chainID []byte, prm params.Params, roots []op.PubKey, threshold uint8, anchors []op.Anchor) []byte {
	t.Helper()
	g := genesis.Genesis{ChainID: string(chainID), Time: opgen.Start, Params: prm, Threshold: threshold}
	for _, k := range roots {
		g.RootKeys = append(g.RootKeys, genesis.KeyOf(k))
	}
	for _, a := range anchors {
		g.Anchors = append(g.Anchors, genesis.Anchor{Validator: hex.EncodeToString(a.Validator[:]), Freshness: genesis.KeyOf(a.Freshness)})
	}
	b, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func stateAnchors(t testing.TB, st *state.State) op.Anchors {
	t.Helper()
	var items []op.Anchor
	for _, a := range st.Control().Anchors {
		k := st.Key(a.Freshness)
		items = append(items, op.Anchor{Validator: a.Validator, Freshness: op.PubKey{Alg: k.Alg, Bytes: slices.Clone(k.Raw())}})
	}
	set, err := op.NewAnchors(items...)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

type snapInput struct {
	doc     []byte
	control []Entry
	regens  []RegenEntry
	entries []Entry
	bounds  Bounds
}

func (in *snapInput) file(t testing.TB, st *state.State, p *Params) (FileV2, error) {
	t.Helper()
	w := NewPageWriter(p, in.bounds)
	for _, e := range in.entries {
		if err := w.Add(e); err != nil {
			return FileV2{}, err
		}
	}
	head := Head{ChainID: st.ChainID(), Regenesis: uint64(len(in.regens)), Height: in.bounds.Height, Time: in.bounds.Time,
		AppHash: st.Commit(), AnchorsPrev: stateAnchors(t, st)}
	var tk Taker
	meta := tk.Meta(st, 4)
	chunks := make([][]byte, meta.Chunks())
	for i := range chunks {
		chunks[i] = AppendChunk(nil, st, &meta, i)
	}
	c := Control{GenesisHash: sha256.Sum256(in.doc), Genesis: in.doc, Regenesis: in.regens, Ops: in.control}
	return NewFileV2(head, meta, chunks, c, w.Pages(), p)
}

func netInput(t testing.TB, n *opgen.Net) *snapInput {
	t.Helper()
	in := &snapInput{doc: genesisDoc(t, opgen.GenesisChainID(), n.S.Params(), []op.PubKey{n.Keys.Get("r1").Pub}, 1,
		[]op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: n.Keys.Get("f1").Pub}})}
	lim := op.Limits{MaxList: 64, MaxPathDepth: 1}
	for _, s := range n.Ops {
		in.bounds = Bounds{Height: s.Height, Time: opgen.At(s.Time)}
		if !s.Applied() {
			continue
		}
		e := Entry{Height: s.Height, Time: opgen.At(s.Time), Tx: s.Tx}
		switch s.K {
		case "regen":
			r, err := regen.Decode(s.Tx, &lim)
			if err != nil {
				t.Fatal(err)
			}
			in.regens = append(in.regens, RegenEntry{Height: r.Height, Record: r})
		case "rootKeys", "anchorSet":
			in.control = append(in.control, e)
		default:
			in.entries = append(in.entries, e)
		}
	}
	return in
}

func buildIndex(t testing.TB, st *state.State, in *snapInput) (*Index, error) {
	t.Helper()
	p := DefaultParams()
	f, err := in.file(t, st, &p)
	if err != nil {
		t.Fatalf("file: %v", err)
	}
	ix := &Index{}
	return ix, ix.Build(st, &f, &p)
}

type scenarioIndex struct {
	t  *testing.T
	n  *opgen.Net
	ix *Index
}

func (s *scenarioIndex) pos(id int) uint32 {
	h := s.n.Ops[id].Height
	for i := range s.ix.ops {
		if s.ix.ops[i].Height == h {
			return uint32(i)
		}
	}
	s.t.Fatalf("op %d is not carried", id)
	return 0
}

func (s *scenarioIndex) era(id int) state.EID {
	e, ok := s.n.S.EraByRef(op.EraRef{Author: s.n.Ops[id].Author, Counter: s.n.Ops[id].Counter})
	if !ok {
		s.t.Fatalf("op %d made no era", id)
	}
	return e
}

func (s *scenarioIndex) fact(id int) state.FID {
	f, ok := s.n.S.FactByRef(op.FactRef{Author: s.n.Ops[id].Author, Counter: s.n.Ops[id].Counter})
	if !ok {
		s.t.Fatalf("op %d made no fact", id)
	}
	return f
}

func (s *scenarioIndex) key(name string) state.KID {
	k, ok := s.n.S.KeyByID(s.n.Keys.Get(name).ID)
	if !ok {
		s.t.Fatalf("key %s is not in the state", name)
	}
	return k
}

func (s *scenarioIndex) end() uint32 {
	return uint32(s.ix.Len())
}

func (s *scenarioIndex) issuer(e state.EID, p uint32, want state.EID, by state.KID) {
	s.t.Helper()
	got, author, ok := s.ix.IssuerAt(e, p)
	if !ok || got != want || author != by {
		s.t.Errorf("issuer of era %d at %d: %d by %d (%v), want %d by %d", e, p, got, author, ok, want, by)
	}
}

func (s *scenarioIndex) noIssuer(e state.EID, p uint32) {
	s.t.Helper()
	if _, _, ok := s.ix.IssuerAt(e, p); ok {
		s.t.Errorf("era %d has an issuer at %d", e, p)
	}
}

func (s *scenarioIndex) term(e state.EID, p uint32, want int) {
	s.t.Helper()
	got, ok := s.ix.TermAt(e, p)
	if want < 0 {
		if ok {
			s.t.Errorf("era %d has a term at %d", e, p)
		}
		return
	}
	if !ok || got != opgen.At(want) {
		s.t.Errorf("term of era %d at %d: %d (%v), want %d", e, p, got, ok, opgen.At(want))
	}
}

func (s *scenarioIndex) basis(f state.FID, p uint32, want state.EID, by state.KID) {
	s.t.Helper()
	got, author, ok := s.ix.BasisAt(f, p)
	if !ok || got != want || author != by {
		s.t.Errorf("basis of fact %d at %d: %d by %d (%v), want %d by %d", f, p, got, author, ok, want, by)
	}
}

func (s *scenarioIndex) keyAt(subject state.KID, p uint32, want state.KID) {
	s.t.Helper()
	got, ok := s.ix.KeyAt(subject, p)
	if want == state.NoKey {
		if ok {
			s.t.Errorf("subject %d has a key at %d", subject, p)
		}
		return
	}
	if !ok || got != want {
		s.t.Errorf("key of subject %d at %d: %d (%v), want %d", subject, p, got, ok, want)
	}
}

func runNet(t *testing.T, name string, extra func(n *opgen.Net)) *opgen.Net {
	t.Helper()
	if extra != nil {
		n := opgen.NewNet()
		extra(n)
		return n
	}
	sc, ok := opgen.ByName(name)
	if !ok {
		t.Fatalf("no scenario %s", name)
	}
	return opgen.Run(sc)
}

func TestIndexScenarios(t *testing.T) {
	A, B, U := "A1", "B1", "U1"
	for _, tc := range []struct {
		name  string
		run   func(n *opgen.Net)
		check func(s *scenarioIndex)
	}{
		{"sNet", nil, func(s *scenarioIndex) {
			a, u := s.era(0), s.era(1)
			s.issuer(a, s.end(), state.NoEra, state.NoKey)
			s.noIssuer(u, s.pos(1))
			s.issuer(u, s.pos(1)+1, a, s.key(A))
			s.term(a, s.end(), 8)
			s.term(u, s.pos(1), -1)
			s.term(u, s.end(), 1+6)
			n1, n2, allow := s.fact(2), s.fact(3), s.fact(4)
			s.basis(n1, s.end(), u, s.key(U))
			s.basis(n2, s.end(), u, s.key(U))
			s.basis(allow, s.end(), u, s.key(U))
			if _, _, ok := s.ix.BasisAt(n2, s.pos(3)); ok {
				s.t.Error("n2 has a basis before its Enroll")
			}
			if got, ok := s.ix.GrantSubject(u, s.end()); !ok || got != s.key(U) {
				s.t.Errorf("subject of u: %d", got)
			}
			if at, ok := s.ix.Created(n1); !ok || at != s.pos(2) {
				s.t.Errorf("n1 created at %d", at)
			}
			if s.ix.Introduced(s.key("n1")) != s.pos(2)+1 || !s.ix.KeyFreeAt(s.key("n1"), s.pos(2)) || s.ix.KeyFreeAt(s.key("n1"), s.pos(2)+1) {
				s.t.Error("n1 is not introduced by its Enroll")
			}
			if s.ix.Introduced(s.key("r1")) != 0 || s.ix.Introduced(s.key("f1")) != 0 {
				s.t.Error("genesis keys are not introduced at the start")
			}
			s.keyAt(s.key(A), s.pos(0), state.NoKey)
			s.keyAt(s.key(A), s.pos(0)+1, s.key(A))
		}},
		{"sAdopt", nil, func(s *scenarioIndex) {
			a, b, u := s.era(0), s.era(1), s.era(2)
			s.issuer(u, s.pos(4), a, s.key(A))
			s.issuer(u, s.pos(4)+1, b, s.key(B))
			s.issuer(b, s.end(), state.NoEra, state.NoKey)
			s.term(a, s.end(), 6)
			s.term(b, s.end(), 1+6)
			s.term(u, s.end(), 2+6)
			var revokes []uint32
			s.ix.EraRevokes(a, s.end(), func(p uint32) bool { revokes = append(revokes, p); return true })
			if !slices.Equal(revokes, []uint32{s.pos(3)}) {
				s.t.Errorf("revokes of a: %v", revokes)
			}
			adopt := s.ix.Op(s.pos(4))
			if adopt.Kind != op.KindAdopt || !slices.Equal(s.ix.Refs(adopt.Lo, adopt.Mid), []uint32{uint32(u)}) || adopt.Mid != adopt.Hi || adopt.Era != b {
				s.t.Errorf("adopt op: %+v", adopt)
			}
		}},
		{"sExtended", nil, func(s *scenarioIndex) {
			u := s.era(1)
			s.term(u, s.pos(2), 1+2)
			s.term(u, s.pos(2)+1, 2+5)
			if o := s.ix.Op(s.pos(2)); o.Target != uint32(u) || o.Era != s.era(0) {
				s.t.Errorf("extend op: %+v", o)
			}
		}},
		{"sRotated", nil, func(s *scenarioIndex) {
			s.keyAt(s.key(A), s.pos(1), s.key(A))
			s.keyAt(s.key(A), s.pos(1)+1, s.key("A2"))
			if s.ix.Introduced(s.key("A2")) != s.pos(1)+1 {
				s.t.Error("A2 is not introduced by the Rotate")
			}
			if s.ix.LastCounter(s.key(A)) != 1 || s.ix.LastCounter(s.key("A2")) != 0 {
				s.t.Error("counters")
			}
		}},
		{"sRootRotated", nil, func(s *scenarioIndex) {
			keys, th := s.ix.RootAt(0)
			if !slices.Equal(keys, []state.KID{s.key("r1")}) || th != 1 {
				s.t.Errorf("root at 0: %v", keys)
			}
			keys, _ = s.ix.RootAt(1)
			if !slices.Equal(keys, []state.KID{s.key("r2")}) || s.ix.Op(0).Part != ControlPart {
				s.t.Errorf("root at 1: %v", keys)
			}
		}},
		{"sInviteOnce", nil, func(s *scenarioIndex) {
			a, inv, node := s.era(0), s.fact(1), s.fact(2)
			s.basis(inv, s.end(), a, s.key(A))
			s.basis(node, s.end(), a, s.key(A))
			if got, ok := s.ix.InviteOf(node); !ok || got != inv {
				s.t.Errorf("invite of node: %d", got)
			}
			if o := s.ix.Op(s.pos(2)); o.Flags&FlagByInvite == 0 || o.Author != s.key("i1") || o.Subject != state.NoKey {
				s.t.Errorf("enroll by invite: %+v", o)
			}
		}},
		{"adoptFact", func(n *opgen.Net) {
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 10))
			n.Hon("B", opgen.PEnroll(1, "", "n1"))
			n.Hon(opgen.Root, opgen.PX("revokeEra", opgen.NoEra, 1))
			n.Hon("A", opgen.PX("adoptFact", 0, 2))
		}, func(s *scenarioIndex) {
			a, b, node := s.era(0), s.era(1), s.fact(2)
			if len(s.n.Ops) != 5 || !s.n.Ops[4].Applied() {
				s.t.Fatalf("the Adopt was refused: %v", s.n.Ops[len(s.n.Ops)-1].Err)
			}
			s.basis(node, s.pos(4), b, s.key(B))
			s.basis(node, s.pos(4)+1, a, s.key(A))
			adopt := s.ix.Op(s.pos(4))
			if adopt.Lo != adopt.Mid || !slices.Equal(s.ix.Refs(adopt.Mid, adopt.Hi), []uint32{uint32(node)}) {
				s.t.Errorf("adopt op: %+v", adopt)
			}
		}},
		{"regenesis", func(n *opgen.Net) {
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
			n.Hon(opgen.Root, opgen.PK("regen"))
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 10))
			n.Hon("A", opgen.PGrant(0, "U", opgen.Admin("t1"), 1, 8))
		}, func(s *scenarioIndex) {
			if !s.n.Ops[3].Applied() {
				s.t.Fatalf("the Grant after Regenesis was refused: %v", s.n.Ops[3].Err)
			}
			first := s.ix.ChainIDAt(s.n.Ops[0].Height)
			second := s.ix.ChainIDAt(s.n.Ops[2].Height)
			if string(first) != string(opgen.GenesisChainID()) || string(second) != string(s.n.S.ChainID()) || string(first) == string(second) {
				s.t.Errorf("chains %s %s", first, second)
			}
			s.issuer(s.era(3), s.end(), s.era(0), s.key(A))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := runNet(t, tc.name, tc.run)
			ix, err := buildIndex(t, n.S, netInput(t, n))
			if err != nil {
				t.Fatal(err)
			}
			tc.check(&scenarioIndex{t: t, n: n, ix: ix})
		})
	}
}

func TestIndexAllScenariosBuild(t *testing.T) {
	for _, sc := range opgen.Scenarios {
		n := opgen.Run(sc)
		if len(n.Ops) > 0 && n.Ops[0].K == "regen" {
			continue
		}
		in := netInput(t, n)
		if _, err := buildIndex(t, n.S, in); err != nil {
			t.Errorf("%s: %v", sc.Name, err)
		}
	}
}

type loadSnap struct {
	st *state.State
	in *snapInput
}

var (
	loadSnaps   = map[[3]int]*loadSnap{}
	loadSnapsMu sync.Mutex
)

func loadInput(t testing.TB, mode opgen.Mode, nodes, ops int) *loadSnap {
	t.Helper()
	loadSnapsMu.Lock()
	defer loadSnapsMu.Unlock()
	key := [3]int{int(mode), nodes, ops}
	if s := loadSnaps[key]; s != nil {
		return s
	}
	in := &snapInput{}
	st, err := opgen.Load(opgen.LoadConfig{Seed: 5, Mode: mode, Nodes: nodes, Ops: ops, P256: 10}, func(b *opgen.Block) error {
		for _, tx := range b.Txs {
			in.entries = append(in.entries, Entry{Height: b.Height, Time: b.Time, Tx: tx})
		}
		in.bounds = Bounds{Height: b.Height, Time: b.Time}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	in.doc = genesisDoc(t, []byte("writ-load"), st.State.Params(), []op.PubKey{opgen.NewEd25519("load/root").Pub}, 1,
		[]op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: opgen.NewEd25519("load/anchor").Pub}})
	s := &loadSnap{st: st.State, in: in}
	loadSnaps[key] = s
	return s
}

func TestIndexLoad(t *testing.T) {
	for _, mode := range []opgen.Mode{opgen.Growth, opgen.Churn} {
		ls := loadInput(t, mode, 200, 3000)
		ix, err := buildIndex(t, ls.st, ls.in)
		if err != nil {
			t.Fatal(err)
		}
		if ix.Len() != len(ls.in.entries) {
			t.Fatalf("%d of %d ops", ix.Len(), len(ls.in.entries))
		}
		for i := range ix.Len() {
			if string(ix.Tx(uint32(i))) != string(ls.in.entries[i].Tx) {
				t.Fatalf("tx %d differs", i)
			}
		}
		for e := range ls.st.Eras() {
			era := ls.st.Era(state.EID(e))
			got, _, ok := ix.IssuerAt(state.EID(e), uint32(ix.Len()))
			if !ok || got != era.Issuer {
				t.Fatalf("mode %d era %d: issuer %d, state %d", mode, e, got, era.Issuer)
			}
			if term, _ := ix.TermAt(state.EID(e), uint32(ix.Len())); term != era.Term {
				t.Fatalf("mode %d era %d: term %d, state %d", mode, e, term, era.Term)
			}
		}
		for f := range ls.st.Facts() {
			fact := ls.st.Fact(state.FID(f))
			if fact.Kind == state.FactPool || fact.Kind == state.FactInvite || fact.Kind == state.FactNode || fact.Kind == state.FactTag {
				got, _, ok := ix.BasisAt(state.FID(f), uint32(ix.Len()))
				if !ok || got != fact.Basis {
					t.Fatalf("mode %d fact %d: basis %d, state %d", mode, f, got, fact.Basis)
				}
			}
		}
		for k := range ls.st.Keys() {
			key := ls.st.Key(state.KID(k))
			if key.Role != state.RoleSubject || ls.st.Subject(state.KID(k)) != state.KID(k) {
				continue
			}
			if got, ok := ix.KeyAt(state.KID(k), uint32(ix.Len())); !ok || got != ls.st.Current(state.KID(k)) {
				t.Fatalf("mode %d subject %d: key %d, state %d", mode, k, got, ls.st.Current(state.KID(k)))
			}
		}
	}
}

func TestIndexNoAllocs(t *testing.T) {
	p := DefaultParams()
	for _, ops := range []int{500, 5000} {
		ls := loadInput(t, opgen.Churn, 200, ops)
		f, err := ls.in.file(t, ls.st, &p)
		if err != nil {
			t.Fatal(err)
		}
		var ix Index
		if err := ix.Build(ls.st, &f, &p); err != nil {
			t.Fatal(err)
		}
		allocs := testing.AllocsPerRun(5, func() {
			if err := ix.Build(ls.st, &f, &p); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("%d ops: %v allocations per build", ops, allocs)
		}
	}
}

func signRoot(t testing.TB, root *opgen.Key, o *op.Op, cosigners ...*opgen.Key) []byte {
	t.Helper()
	msg := op.AppendSigned(nil, o)
	r := root.Sign(msg)
	var sigs []*sig.Signature
	for _, k := range cosigners {
		s := k.Sign(msg)
		sigs = append(sigs, &s)
	}
	return op.AppendEnvelope(nil, o, []op.RootSig{{Index: 0, Sig: &r}}, sigs)
}

type anchorNet struct {
	st      *state.State
	root    *opgen.Key
	chainID []byte
	in      *snapInput
	chain   *fold.Chain
	counter uint64
}

func newAnchorNet(t testing.TB) *anchorNet {
	t.Helper()
	an := &anchorNet{root: opgen.NewEd25519("anchors/root"), chainID: []byte("writ-anchors")}
	prm := params.Default()
	var anchors []op.Anchor
	for i := range 4 {
		anchors = append(anchors, op.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Freshness: opgen.NewEd25519("anchors/f" + string(rune('a'+i))).Pub})
	}
	st, err := state.New(&state.Genesis{ChainID: an.chainID, Params: prm, RootKeys: []op.PubKey{an.root.Pub}, Threshold: 1, Anchors: anchors})
	if err != nil {
		t.Fatal(err)
	}
	st.Commit()
	an.st, an.chain = st, fold.NewReplica(st, fold.Ed25519P256{}, opgen.Start)
	an.in = &snapInput{doc: genesisDoc(t, an.chainID, prm, []op.PubKey{an.root.Pub}, 1, anchors)}
	return an
}

func (an *anchorNet) anchorSet(t testing.TB, h, tm uint64, add byte, apply bool) []byte {
	t.Helper()
	fresh := opgen.NewEd25519("anchors/new" + string(rune('a'+add)))
	an.counter++
	o := op.Op{ChainID: an.chainID, Counter: an.counter, NotAfter: tm + 60, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: mustV(op.NewValidators()), Add: mustA(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{add}, Freshness: fresh.Pub}))}
	tx := signRoot(t, an.root, &o, fresh)
	if apply {
		errs := []error{nil}
		if _, err := an.chain.Replay([][]byte{tx}, tm, errs); err != nil || errs[0] != nil {
			t.Fatalf("anchor set refused: %v %v", err, errs[0])
		}
	}
	an.in.control = append(an.in.control, Entry{Height: h, Time: tm, Tx: tx})
	an.in.bounds = Bounds{Height: h, Time: tm}
	return tx
}

func mustV(v op.Validators, err error) op.Validators {
	if err != nil {
		panic(err)
	}
	return v
}

func mustA(v op.Anchors, err error) op.Anchors {
	if err != nil {
		panic(err)
	}
	return v
}

func TestIndexAnchorTimeline(t *testing.T) {
	an := newAnchorNet(t)
	an.anchorSet(t, 2, opgen.Start+10, 9, true)
	ix, err := buildIndex(t, an.st, an.in)
	if err != nil {
		t.Fatal(err)
	}
	if len(ix.AnchorsAt(0)) != 4 || len(ix.AnchorsAt(1)) != 5 || ix.AnchorsAt(1)[4].Validator != (op.ValidatorKey{9}) {
		t.Fatalf("anchors %v %v", ix.AnchorsAt(0), ix.AnchorsAt(1))
	}
	k := ix.AnchorsAt(1)[4].Freshness
	if ix.Introduced(k) != 1 {
		t.Fatalf("the new freshness key is introduced at %d", ix.Introduced(k))
	}
	dropped := *an.in
	dropped.control = nil
	if _, err := buildIndex(t, an.st, &dropped); !errors.Is(err, ErrControlEnd) {
		t.Fatalf("AnchorSet dropped: %v", err)
	}
	an.anchorSet(t, 2, opgen.Start+10, 10, false)
	if _, err := buildIndex(t, an.st, an.in); !errors.Is(err, ErrTimeline) {
		t.Fatalf("two anchor changes in one block over a third: %v", err)
	}
}

func (an *anchorNet) grant(t testing.TB, name string, tm uint64) []byte {
	t.Helper()
	subject := opgen.NewEd25519("anchors/" + name)
	an.counter++
	o := op.Op{ChainID: an.chainID, Counter: an.counter, NotAfter: tm + 60, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: subject.Pub, Label: []byte(name), Caps: opgen.Caps(opgen.Admin("t1")), NodeLimit: 1, DeviceLimit: 1,
		FactLimit: 1, Term: tm + 1000, Guards: must1(op.NewSubjects())}
	return signRoot(t, an.root, &o, subject)
}

func (an *anchorNet) replay(t testing.TB, tm uint64, txs ...[]byte) {
	t.Helper()
	errs := make([]error, len(txs))
	if _, err := an.chain.Replay(txs, tm, errs); err != nil {
		t.Fatal(err)
	}
	for i, err := range errs {
		if err != nil {
			t.Fatalf("tx %d refused by the fold: %v", i, err)
		}
	}
}

func TestIndexBlockOrder(t *testing.T) {
	t.Run("grant then anchor set", func(t *testing.T) {
		an := newAnchorNet(t)
		tm := opgen.Start + 10
		g := an.grant(t, "a", tm)
		as := an.anchorSet(t, 2, tm, 9, false)
		an.replay(t, tm, g, as)
		an.in.entries = []Entry{{Height: 2, Time: tm, Tx: g}}
		ix, err := buildIndex(t, an.st, an.in)
		if err != nil {
			t.Fatal(err)
		}
		if ix.Op(0).Kind != op.KindGrant || ix.Op(1).Kind != op.KindAnchorSet || len(ix.AnchorsAt(1)) != 4 || len(ix.AnchorsAt(2)) != 5 {
			t.Fatalf("order %d %d", ix.Op(0).Kind, ix.Op(1).Kind)
		}
	})
	t.Run("root keys then revoke", func(t *testing.T) {
		an := newAnchorNet(t)
		t1, t2 := opgen.Start+10, opgen.Start+20
		g := an.grant(t, "a", t1)
		an.replay(t, t1, g)
		next := opgen.NewEd25519("anchors/r2")
		an.counter++
		rk := op.Op{ChainID: an.chainID, Counter: an.counter, NotAfter: t2 + 60, Kind: op.KindRootKeys}
		rk.Body.RootKeys = op.RootKeys{Keys: must1(op.NewPubKeys(next.Pub)), Threshold: 1}
		rkTx := signRoot(t, an.root, &rk, next)
		rv := op.Op{ChainID: an.chainID, NotAfter: t2 + 60, Kind: op.KindRevokeEra}
		rv.Body.RevokeEra = op.RevokeEra{Era: op.EraRef{Counter: 1}}
		rvTx := signRoot(t, an.root, &rv)
		an.replay(t, t2, rkTx, rvTx)
		an.in.entries = []Entry{{Height: 1, Time: t1, Tx: g}, {Height: 2, Time: t2, Tx: rvTx}}
		an.in.control = []Entry{{Height: 2, Time: t2, Tx: rkTx}}
		an.in.bounds = Bounds{Height: 2, Time: t2}
		ix, err := buildIndex(t, an.st, an.in)
		if err != nil {
			t.Fatal(err)
		}
		r1, _ := an.st.KeyByID(an.root.ID)
		r2, _ := an.st.KeyByID(next.ID)
		if ix.Op(1).Kind != op.KindRevokeEra || ix.Op(2).Kind != op.KindRootKeys {
			t.Fatalf("order %d %d", ix.Op(1).Kind, ix.Op(2).Kind)
		}
		if keys, _ := ix.RootAt(1); !slices.Equal(keys, []state.KID{r1}) {
			t.Fatalf("root at the Revoke: %v", keys)
		}
		if keys, _ := ix.RootAt(3); !slices.Equal(keys, []state.KID{r2}) {
			t.Fatalf("root after RootKeys: %v", keys)
		}
	})
}

func TestIndexRevokesFirst(t *testing.T) {
	an := newAnchorNet(t)
	t1, t2 := opgen.Start+10, opgen.Start+20
	ga := an.grant(t, "a", t1)
	an.replay(t, t1, ga)
	gb := an.grant(t, "b", t2)
	rv := op.Op{ChainID: an.chainID, NotAfter: t2 + 60, Kind: op.KindRevokeEra}
	rv.Body.RevokeEra = op.RevokeEra{Era: op.EraRef{Counter: 1}}
	rvTx := signRoot(t, an.root, &rv)
	an.replay(t, t2, gb, rvTx)
	an.in.entries = []Entry{{Height: 1, Time: t1, Tx: ga}, {Height: 2, Time: t2, Tx: gb}, {Height: 2, Time: t2, Tx: rvTx}}
	an.in.bounds = Bounds{Height: 2, Time: t2}
	ix, err := buildIndex(t, an.st, an.in)
	if err != nil {
		t.Fatal(err)
	}
	if ix.Op(1).Kind != op.KindRevokeEra || ix.Op(2).Kind != op.KindGrant {
		t.Fatalf("order %d %d", ix.Op(1).Kind, ix.Op(2).Kind)
	}
}

func TestIndexRegenesisAllocs(t *testing.T) {
	n := regenNet(t)
	in := netInput(t, n)
	p := DefaultParams()
	f, err := in.file(t, n.S, &p)
	if err != nil {
		t.Fatal(err)
	}
	var ix Index
	if err := ix.Build(n.S, &f, &p); err != nil {
		t.Fatal(err)
	}
	allocs := testing.AllocsPerRun(5, func() {
		if err := ix.Build(n.S, &f, &p); err != nil {
			t.Fatal(err)
		}
	})
	t.Logf("%v allocations per build with one Regenesis record", allocs)
	if allocs > 4 {
		t.Fatalf("%v allocations per build with one Regenesis record", allocs)
	}
}
