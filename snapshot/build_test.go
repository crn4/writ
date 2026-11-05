package snapshot

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

type sliceSource []Entry

func (s sliceSource) Ops(yield func(Entry) bool) error {
	for _, e := range s {
		if !yield(e) {
			return nil
		}
	}
	return nil
}

func netBuildInput(t testing.TB, n *opgen.Net) *Input {
	t.Helper()
	ni := netInput(t, n)
	var src sliceSource
	last := uint64(0)
	for _, s := range n.Ops {
		last = s.Height
		if s.Applied() && s.K != "regen" {
			src = append(src, Entry{Height: s.Height, Time: opgen.At(s.Time), Tx: s.Tx})
		}
	}
	return &Input{State: n.S, Height: last + 1, Time: opgen.At(n.T), AnchorsPrev: stateAnchors(t, n.S), Genesis: ni.doc,
		Regenesis: ni.regens, Source: src}
}

func carriedIDs(t testing.TB, n *opgen.Net, f *FileV2, p *Params) []int {
	t.Helper()
	ids := []int{}
	find := func(tx []byte) {
		for i := range n.Ops {
			if bytes.Equal(n.Ops[i].Tx, tx) {
				ids = append(ids, i)
				return
			}
		}
		t.Fatalf("a carried operation is not in the history")
	}
	for _, e := range f.Control.Ops {
		find(e.Tx)
	}
	for _, r := range f.Control.Regenesis {
		find(r.Record.Append(nil))
	}
	var r PageReader
	r.Reset(p, f.Manifest.Bounds())
	for _, page := range f.Pages() {
		if err := r.Open(page); err != nil {
			t.Fatal(err)
		}
		for e, ok := r.Next(); ok; e, ok = r.Next() {
			find(e.Tx)
		}
	}
	if r.Err() != nil {
		t.Fatal(r.Err())
	}
	slices.Sort(ids)
	return ids
}

func mustBuild(t testing.TB, in *Input, p *Params) FileV2 {
	t.Helper()
	f, err := Build(in, p)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	var ix Index
	if err := ix.Build(in.State, &f, p); err != nil {
		t.Fatalf("the index refuses the built snapshot: %v", err)
	}
	inviteBound(t, in.State, &ix)
	return f
}

func inviteBound(t testing.TB, st *state.State, ix *Index) {
	t.Helper()
	uses := map[state.FID]uint32{}
	for i := range uint32(ix.Len()) {
		if o := ix.Op(i); o.Flags&FlagByInvite != 0 {
			uses[state.FID(st.Key(o.Author).Owner)]++
		}
	}
	lim := st.Params().Limits
	var env op.Envelope
	for inv, n := range uses {
		at, ok := ix.Created(inv)
		if !ok {
			t.Fatalf("invite %d: its Enrolls are carried without it", inv)
		}
		if err := env.Decode(ix.Tx(at), &lim); err != nil {
			t.Fatal(err)
		}
		if k := env.Op.Body.Invite.Enrollments; n > k || st.Invite(inv).Remaining > k-n {
			t.Fatalf("invite %d: %d carried Enrolls, %d remaining, %d enrollments", inv, n, st.Invite(inv).Remaining, k)
		}
	}
}

var modelCarried = map[string][]int{
	"sNet":                   {0, 1, 2, 3, 4},
	"sRevoked":               {0, 1, 2, 3, 4, 5},
	"sRetired":               {0, 3},
	"sAdopt":                 {0, 1, 2, 3, 4},
	"sRotated":               {0, 1},
	"sRootRotated":           {0},
	"sInvite":                {0, 1},
	"sPersonal":              {0, 1, 2, 3},
	"sExtended":              {0, 1, 2},
	"sCosig":                 {0},
	"sWide":                  {0},
	"sDead":                  {},
	"sTermNow":               {},
	"sChain":                 {0, 1, 2, 3, 5},
	"sDeadExtend":            {1},
	"sExtendOther":           {0},
	"sForeign":               {0, 1},
	"sArea":                  {0},
	"sDupKey":                {0, 1},
	"sDupKeyGone":            {0},
	"sDeadOld":               {0},
	"sInviteTwice":           {0, 1, 2},
	"sInviteOnce":            {0, 1, 2},
	"sAdoptPre":              {0, 1, 2, 3},
	"sAdoptLate":             {},
	"sPool":                  {0, 1, 2, 3},
	"sPoolRetracted":         {0, 1, 2},
	"sFiat":                  {0, 1, 2},
	"sFiatChain":             {0, 1, 2, 3},
	"sFiat2":                 {0, 1, 2, 3},
	"sThiefRevoke":           {0, 1, 2},
	"sAdoptLateSubj":         {},
	"sPrevExtended":          {0, 1, 2, 3, 4, 5},
	"sAdoptSubj":             {0, 1, 2, 3, 4},
	"sEarlyRevoke":           {0, 2, 3},
	"sDoubleAdopt":           {0, 1, 2, 3},
	"sMidAdopt":              {1, 2},
	"sTwoAdopts":             {0, 1, 2, 3, 4, 5},
	"sInvalidCreate":         {3},
	"sPrevWide":              {0, 4},
	"sDeadKey":               {0, 1, 2},
	"liveKey":                {0, 1, 2, 4},
	"rotateBeforeFirstGrant": {0, 4},
	"seedNet":                {0, 1, 2, 3},
	"seedAdopt":              {0, 1, 2},
	"seedAdopt2":             {0, 1, 2, 3, 4},
	"seedFiat":               {0, 1, 2},
	"seedFiatChain":          {0, 1, 2, 3},
	"seedCreate":             {3},
	"seedMid":                {1, 2},
	"seedWide":               {0, 4},
	"seedPool":               {0, 1, 2, 3},
}

func TestBuildScenariosAsModel(t *testing.T) {
	p := DefaultParams()
	seen := 0
	for _, sc := range opgen.Scenarios {
		n := opgen.Run(sc)
		if n.Ops[0].K == "regen" {
			continue
		}
		want, ok := modelCarried[sc.Name]
		if !ok {
			t.Errorf("%s: no model set", sc.Name)
			continue
		}
		seen++
		f := mustBuild(t, netBuildInput(t, n), &p)
		if got := carriedIDs(t, n, &f, &p); !slices.Equal(got, want) {
			t.Errorf("%s: carried %v, model %v", sc.Name, got, want)
		}
	}
	if seen != len(modelCarried) {
		t.Errorf("%d scenarios checked, %d in the model table", seen, len(modelCarried))
	}
}

type miniNet struct {
	t       testing.TB
	keys    *opgen.Keys
	st      *state.State
	chain   *fold.Chain
	doc     []byte
	src     sliceSource
	height  uint64
	tm      int
	ctr     map[string]uint64
	rootCtr uint64
	refs    []op.EraRef
	txs     [][]byte
}

var miniChainID = []byte("writ-mini")

func newMiniNet(t testing.TB) *miniNet {
	t.Helper()
	ks := opgen.NewKeys()
	prm := params.Default()
	prm.NotAfterWindow, prm.OrphanWindow, prm.Quarantine = opgen.Unit, opgen.Orph*opgen.Unit, opgen.Unit
	roots := []op.PubKey{ks.Get("r1").Pub}
	anchors := []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: ks.Get("f1").Pub}}
	st, err := state.New(&state.Genesis{ChainID: miniChainID, Params: prm, RootKeys: roots, Threshold: 1, Anchors: anchors})
	if err != nil {
		t.Fatal(err)
	}
	st.Commit()
	return &miniNet{t: t, keys: ks, st: st, chain: fold.NewReplica(st, fold.Ed25519P256{}, opgen.Start),
		doc: genesisDoc(t, miniChainID, prm, roots, 1, anchors), ctr: map[string]uint64{}}
}

func (m *miniNet) do(author string, era int, kind op.Kind, body func(*op.Body), cosign []string, force bool) int {
	m.t.Helper()
	o := op.Op{ChainID: miniChainID, NotAfter: opgen.At(m.tm + 1), Kind: kind}
	switch {
	case kind.IsRevoke():
	case author == "":
		o.Counter = m.rootCtr + 1
	default:
		o.Counter = m.ctr[author] + 1
	}
	if author != "" {
		o.Author = m.keys.Get(author).ID
	}
	if era >= 0 {
		o.HasEra, o.Era = true, m.refs[era]
	}
	body(&o.Body)
	msg := op.AppendSigned(nil, &o)
	var roots []op.RootSig
	var sigs []*sig.Signature
	if author == "" {
		s := m.keys.Get("r1").Sign(msg)
		roots = []op.RootSig{{Index: 0, Sig: &s}}
	} else {
		s := m.keys.Get(author).Sign(msg)
		sigs = append(sigs, &s)
	}
	for _, c := range cosign {
		s := m.keys.Get(c).Sign(msg)
		sigs = append(sigs, &s)
	}
	tx := op.AppendEnvelope(nil, &o, roots, sigs)
	m.height++
	errs := []error{nil}
	if _, err := m.chain.Replay([][]byte{tx}, opgen.At(m.tm), errs); err != nil {
		m.t.Fatal(err)
	}
	if force != (errs[0] != nil) {
		m.t.Fatalf("op %d (kind %d): %v", len(m.txs), kind, errs[0])
	}
	if !force && !kind.IsRevoke() {
		if author == "" {
			m.rootCtr++
		} else {
			m.ctr[author]++
		}
	}
	m.refs = append(m.refs, op.EraRef{Author: o.Author, Counter: o.Counter})
	m.txs = append(m.txs, tx)
	m.src = append(m.src, Entry{Height: m.height, Time: opgen.At(m.tm), Tx: tx})
	m.tm++
	return len(m.txs) - 1
}

func (m *miniNet) grant(author string, era int, subject string, label string, caps []opgen.Cap, d int, guards ...string) int {
	m.t.Helper()
	var ids []op.KeyID
	for _, g := range guards {
		ids = append(ids, m.keys.Get(g).ID)
	}
	gs, err := op.NewSubjects(ids...)
	if err != nil {
		m.t.Fatal(err)
	}
	term := opgen.At(m.tm + d)
	return m.do(author, era, op.KindGrant, func(b *op.Body) {
		var l []byte
		if label != "" {
			l = []byte(label)
		}
		b.Grant = op.Grant{Subject: m.keys.Get(subject).Pub, Label: l, Caps: opgen.Caps(caps), NodeLimit: 4, DeviceLimit: 4, FactLimit: 16,
			Term: term, Guards: gs}
	}, []string{subject}, false)
}

func (m *miniNet) enroll(author string, era int, node string) int {
	m.t.Helper()
	return m.do(author, era, op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: m.keys.Get(node).Pub, WireGuard: [32]byte{byte(len(m.txs))}, Owner: op.Owner{Area: opgen.Path("t1")},
			Name: []byte(node), Tags: mustPaths()}
	}, []string{node}, false)
}

func (m *miniNet) invite(author string, era int, key string) int {
	m.t.Helper()
	expiry := opgen.At(m.tm + 4)
	return m.do(author, era, op.KindInvite, func(b *op.Body) {
		b.Invite = op.Invite{Key: m.keys.Get(key).Pub, Tags: mustPaths(), Owner: opgen.Path("t1"), Enrollments: 1, Expiry: expiry}
	}, []string{key}, false)
}

func factRefs(rs ...op.FactRef) op.FactRefs {
	l, err := op.NewFactRefs(rs...)
	if err != nil {
		panic(err)
	}
	return l
}

func (m *miniNet) input(t int) *Input {
	m.t.Helper()
	return &Input{State: m.st, Height: m.height + 1, Time: opgen.At(t), AnchorsPrev: stateAnchors(m.t, m.st), Genesis: m.doc,
		Source: m.src}
}

func (m *miniNet) carried(f *FileV2, p *Params) []int {
	m.t.Helper()
	ids := []int{}
	var r PageReader
	r.Reset(p, f.Manifest.Bounds())
	for _, page := range f.Pages() {
		if err := r.Open(page); err != nil {
			m.t.Fatal(err)
		}
		for e, ok := r.Next(); ok; e, ok = r.Next() {
			i := slices.IndexFunc(m.txs, func(tx []byte) bool { return bytes.Equal(tx, e.Tx) })
			if i < 0 {
				m.t.Fatal("a carried operation is not in the history")
			}
			ids = append(ids, i)
		}
	}
	slices.Sort(ids)
	return ids
}

func refs(rs ...op.EraRef) op.EraRefs {
	l, err := op.NewEraRefs(rs...)
	if err != nil {
		panic(err)
	}
	return l
}

func noFacts() op.FactRefs {
	l, err := op.NewFactRefs()
	if err != nil {
		panic(err)
	}
	return l
}

var enrollT1 = []opgen.Cap{{Act: "enroll", Area: "t1"}, {Act: "rule", Area: "t1"}}

func TestBuildRuleCases(t *testing.T) {
	p := DefaultParams()
	for _, tc := range []struct {
		name string
		run  func(m *miniNet) (int, []int)
	}{
		{"guard's latest Grant before its proof Revoke and its latest Grant", func(m *miniNet) (int, []int) {
			g1 := m.grant("", -1, "G1", "g", enrollT1, 2)
			m.do("G1", g1, op.KindRotate, func(b *op.Body) { b.Rotate = op.Rotate{New: m.keys.Get("G2").Pub} }, []string{"G2"}, false)
			g2 := m.grant("", -1, "G2", "", enrollT1, 3)
			m.do("G2", g2, op.KindRotate, func(b *op.Body) { b.Rotate = op.Rotate{New: m.keys.Get("G3").Pub} }, []string{"G3"}, false)
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 20, "G1")
			u := m.grant("A1", a, "U1", "u", enrollT1, 20)
			rev := m.do("G3", -1, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, false)
			b := m.grant("", -1, "B1", "b", opgen.Admin("t1"), 20)
			ad := m.do("B1", b, op.KindAdopt, func(bd *op.Body) { bd.Adopt = op.Adopt{Eras: refs(m.refs[u]), Facts: noFacts()} }, nil, false)
			g3 := m.grant("", -1, "G3", "", enrollT1, 1)
			return m.tm + 6, []int{2, 3, a, u, rev, b, ad, g3}
		}},
		{"node of a checked tag", func(m *miniNet) (int, []int) {
			b := m.grant("", -1, "B1", "b", opgen.Admin("t1"), 30)
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 3)
			n := m.do("A1", a, op.KindEnroll, func(b *op.Body) {
				b.Enroll = op.Enroll{Node: m.keys.Get("n1").Pub, WireGuard: [32]byte{1}, Owner: op.Owner{Area: opgen.Path("t1")}, Name: []byte("n1"),
					Tags: mustPaths()}
			}, []string{"n1"}, false)
			tag := m.do("B1", b, op.KindAssert, func(bd *op.Body) {
				bd.Assert = op.Assert{Fact: op.Fact{Kind: op.FactTag, Node: op.FactRef{Author: m.refs[n].Author, Counter: m.refs[n].Counter}, Tag: opgen.Path("t1", "x")}}
			}, nil, false)
			return m.tm + 8, []int{a, n, b, tag}
		}},
		{"era of a carried Rotate", func(m *miniNet) (int, []int) {
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 30)
			e1 := m.grant("A1", a, "U1", "u", enrollT1, 30)
			e2 := m.grant("A1", a, "U1", "", enrollT1, 2)
			rot := m.do("U1", e2, op.KindRotate, func(b *op.Body) { b.Rotate = op.Rotate{New: m.keys.Get("U2").Pub} }, []string{"U2"}, false)
			return m.tm + 8, []int{a, e1, e2, rot}
		}},
		{"Revoke of the former basis's issuer", func(m *miniNet) (int, []int) {
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 30)
			u := m.grant("A1", a, "U1", "u", enrollT1, 30)
			n := m.enroll("U1", u, "n1")
			rev := m.do("", -1, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, false)
			b := m.grant("", -1, "B1", "b", opgen.Admin("t1"), 30)
			ad := m.do("B1", b, op.KindAdopt, func(bd *op.Body) {
				bd.Adopt = op.Adopt{Eras: refs(), Facts: factRefs(op.FactRef{Author: m.refs[n].Author, Counter: m.refs[n].Counter})}
			}, nil, false)
			return m.tm + 1, []int{a, u, n, rev, b, ad}
		}},
		{"invite behind an orphan node", func(m *miniNet) (int, []int) {
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 30)
			inv := m.invite("A1", a, "i1")
			n := m.do("i1", -1, op.KindEnroll, func(b *op.Body) {
				b.Enroll = op.Enroll{Node: m.keys.Get("n1").Pub, WireGuard: [32]byte{1}, ByInvite: true, Name: []byte("n1"), Tags: mustPaths()}
			}, []string{"n1"}, false)
			rev := m.do("", -1, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, false)
			return m.tm + 1, []int{a, inv, n, rev}
		}},
		{"invite of a dead era", func(m *miniNet) (int, []int) {
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 30)
			m.invite("A1", a, "i1")
			m.do("", -1, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, false)
			return m.tm + 1, []int{}
		}},
		{"Rotate between two checked Grants of a subject", func(m *miniNet) (int, []int) {
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 30)
			e1 := m.grant("A1", a, "U1", "u", enrollT1, 30)
			rot := m.do("U1", e1, op.KindRotate, func(b *op.Body) { b.Rotate = op.Rotate{New: m.keys.Get("U2").Pub} }, []string{"U2"}, false)
			e2 := m.grant("A1", a, "U2", "", enrollT1, 30)
			return m.tm + 1, []int{a, e1, rot, e2}
		}},
		{"author's era of a forced Extend", func(m *miniNet) (int, []int) {
			c := m.grant("", -1, "C1", "c", opgen.Admin("t1"), 2)
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 30)
			term := opgen.At(m.tm + 40)
			ext := m.do("C1", c, op.KindExtend, func(b *op.Body) { b.Extend = op.Extend{Era: m.refs[a], Term: term} }, nil, true)
			return m.tm + 8, []int{c, a, ext}
		}},
		{"author's era of a carried Revoke", func(m *miniNet) (int, []int) {
			c := m.grant("", -1, "C1", "c", opgen.Admin("t1"), 2)
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 30)
			u := m.grant("A1", a, "U1", "u", enrollT1, 30)
			rev := m.do("", -1, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, false)
			b := m.grant("", -1, "B1", "b", opgen.Admin("t1"), 30)
			ad := m.do("B1", b, op.KindAdopt, func(bd *op.Body) { bd.Adopt = op.Adopt{Eras: refs(m.refs[u]), Facts: noFacts()} }, nil, false)
			forced := m.do("C1", c, op.KindRevokeEra, func(bd *op.Body) { bd.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, true)
			return m.tm + 8, []int{c, a, u, rev, b, ad, forced}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMiniNet(t)
			at, want := tc.run(m)
			slices.Sort(want)
			f := mustBuild(t, m.input(at), &p)
			if got := m.carried(&f, &p); !slices.Equal(got, want) {
				t.Errorf("carried %v, want %v", got, want)
			}
		})
	}
}

func mustPaths(ps ...op.Path) op.Paths {
	l, err := op.NewPaths(ps...)
	if err != nil {
		panic(err)
	}
	return l
}

func loadBuildInput(t testing.TB, mode opgen.Mode, nodes, ops int) *Input {
	t.Helper()
	ls := loadInput(t, mode, nodes, ops)
	return &Input{State: ls.st, Height: ls.in.bounds.Height, Time: ls.in.bounds.Time, AnchorsPrev: stateAnchors(t, ls.st),
		Genesis: ls.in.doc, Source: sliceSource(ls.in.entries)}
}

func TestBuildLoads(t *testing.T) {
	type grid struct {
		nodes, ops int
	}
	grids := []grid{{500, 10_000}, {5000, 10_000}}
	if !testing.Short() {
		grids = append(grids, grid{500, 100_000}, grid{5000, 100_000})
	}
	p := DefaultParams()
	for _, mode := range []opgen.Mode{opgen.Growth, opgen.Churn} {
		for _, g := range grids {
			in := loadBuildInput(t, mode, g.nodes, g.ops)
			f := mustBuild(t, in, &p)
			total := len(in.Source.(sliceSource))
			carried := int(f.Manifest.OpsCount) + len(f.Control.Ops)
			size := len(f.Append(nil))
			var pages, chunks int
			for _, b := range f.Pages() {
				pages += len(b)
			}
			for _, b := range f.Chunks() {
				chunks += len(b)
			}
			t.Logf("mode %d %d nodes %d ops: carried %d of %d (%.1f%%), records %d, snapshot %d B (chunks %d, pages %d)",
				mode, g.nodes, g.ops, carried, total, 100*float64(carried)/float64(total),
				in.State.Keys()+in.State.Eras()+in.State.Facts(), size, chunks, pages)
			if carried == 0 || carried > total {
				t.Fatalf("carried %d of %d", carried, total)
			}
		}
	}
}

func revokesLast(src sliceSource) (sliceSource, int) {
	out := make(sliceSource, 0, len(src))
	moved := 0
	for i := 0; i < len(src); {
		j := i
		for j < len(src) && src[j].Height == src[i].Height {
			j++
		}
		mixed := false
		for k := i; k < j; k++ {
			if r, _ := op.PeekRevoke(src[k].Tx); !r {
				out = append(out, src[k])
				mixed = true
			}
		}
		for k := i; k < j; k++ {
			if r, _ := op.PeekRevoke(src[k].Tx); r {
				out = append(out, src[k])
				if mixed {
					moved++
				}
			}
		}
		i = j
	}
	return out, moved
}

func snapshotSource(t testing.TB, st *state.State, f *FileV2, p *Params) sliceSource {
	t.Helper()
	var ix Index
	if err := ix.Build(st, f, p); err != nil {
		t.Fatal(err)
	}
	src := make(sliceSource, 0, ix.Len())
	for i := range uint32(ix.Len()) {
		o := ix.Op(i)
		src = append(src, Entry{Height: o.Height, Time: o.Time, Tx: ix.Tx(i)})
	}
	return src
}

func TestBuildDeterministic(t *testing.T) {
	p := smallParams()
	type named struct {
		name string
		in   *Input
	}
	var inputs []named
	for _, sc := range opgen.Scenarios {
		if n := opgen.Run(sc); n.Ops[0].K != "regen" {
			inputs = append(inputs, named{sc.Name, netBuildInput(t, n)})
		}
	}
	for _, mode := range []opgen.Mode{opgen.Growth, opgen.Churn} {
		inputs = append(inputs, named{"load", loadBuildInput(t, mode, 500, 10_000)})
	}
	var reused Builder
	moved := 0
	for _, x := range inputs {
		f := mustBuild(t, x.in, &p)
		want := f.Append(nil)
		again, err := reused.Build(x.in, &p)
		if err != nil || !bytes.Equal(again.Append(nil), want) {
			t.Fatalf("%s: a reused builder differs: %v", x.name, err)
		}
		in := *x.in
		var m int
		in.Source, m = revokesLast(x.in.Source.(sliceSource))
		moved += m
		if g, err := Build(&in, &p); err != nil || !bytes.Equal(g.Append(nil), want) {
			t.Fatalf("%s: revokes placed last in their blocks give another snapshot: %v", x.name, err)
		}
		in.Source = snapshotSource(t, x.in.State, &f, &p)
		if g, err := reused.Build(&in, &p); err != nil || !bytes.Equal(g.Append(nil), want) {
			t.Fatalf("%s: the snapshot's own operations give another snapshot: %v", x.name, err)
		}
	}
	if moved == 0 {
		t.Fatal("no block mixes a Revoke with other operations")
	}
}

type twoFaced struct {
	sliceSource
	calls int
	edit  func(sliceSource) Source
}

func (s *twoFaced) Ops(yield func(Entry) bool) error {
	s.calls++
	if s.calls > 1 {
		return s.edit(s.sliceSource).Ops(yield)
	}
	return s.sliceSource.Ops(yield)
}

type deaf struct{ sliceSource }

func (s deaf) Ops(yield func(Entry) bool) error {
	for _, e := range s.sliceSource {
		yield(e)
	}
	return nil
}

type deafSlice sliceSource

func (s deafSlice) Ops(yield func(Entry) bool) error {
	return deaf{sliceSource(s)}.Ops(yield)
}

var errBroken = errors.New("broken source")

type failing struct{ sliceSource }

func (s failing) Ops(yield func(Entry) bool) error {
	_ = s.sliceSource.Ops(yield)
	return errBroken
}

func TestBuildSourceErrors(t *testing.T) {
	p := DefaultParams()
	n := opgen.Run(opgen.Scenarios[0])
	base := netBuildInput(t, n)
	src := base.Source.(sliceSource)
	for _, tc := range []struct {
		name string
		src  Source
		want error
	}{
		{"shorter", &twoFaced{sliceSource: src, edit: func(s sliceSource) Source { return s[:len(s)-1] }}, ErrSource},
		{"longer", &twoFaced{sliceSource: src, edit: func(s sliceSource) Source { return append(slices.Clone(s), s[len(s)-1]) }}, ErrSource},
		{"other time", &twoFaced{sliceSource: src, edit: func(s sliceSource) Source {
			s = slices.Clone(s)
			s[0].Time++
			return s
		}}, ErrSource},
		{"other op", &twoFaced{sliceSource: src, edit: func(s sliceSource) Source {
			s = slices.Clone(s)
			s[0], s[1] = s[1], s[0]
			return s
		}}, ErrSource},
		{"other tx of the same length", &twoFaced{sliceSource: src, edit: func(s sliceSource) Source {
			s = slices.Clone(s)
			tx := slices.Clone(s[2].Tx)
			tx[len(tx)-1] ^= 1
			s[2].Tx = tx
			return s
		}}, ErrSource},
		{"keeps yielding after an error", deaf{append(sliceSource{src[1], src[0]}, src[2:]...)}, ErrSequence},
		{"keeps yielding after a pass 2 error", &twoFaced{sliceSource: src, edit: func(s sliceSource) Source {
			return deafSlice(append(sliceSource{s[1], s[0]}, s[2:]...))
		}}, ErrSource},
		{"keeps yielding after a bad root op", deaf{append(sliceSource{{Height: src[0].Height, Time: src[0].Time, Tx: src[0].Tx[:len(src[0].Tx)-1]}}, src...)}, ErrOpDecode},
		{"keeps yielding after an extra pass 2 op", &twoFaced{sliceSource: src, edit: func(s sliceSource) Source {
			extra := Entry{Height: s[1].Height, Time: s[1].Time, Tx: s[0].Tx}
			return deafSlice(append(sliceSource{s[0], extra}, s[1:]...))
		}}, ErrSource},
		{"failing", failing{src}, errBroken},
		{"out of order", sliceSource{src[1], src[0]}, ErrSequence},
		{"beyond H", append(slices.Clone(src), Entry{Height: base.Height + 1, Time: base.Time, Tx: src[0].Tx}), ErrSequence},
		{"garbage", append(slices.Clone(src), Entry{Height: base.Height, Time: base.Time, Tx: []byte{0x83, 1, 2, 3}}), ErrOpDecode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := *base
			in.Source = tc.src
			if _, err := Build(&in, &p); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	bad := p
	bad.PageBytes = 0
	if _, err := Build(base, &bad); !errors.Is(err, ErrParams) {
		t.Fatalf("invalid parameters: %v", err)
	}
}

func TestBuildControl(t *testing.T) {
	p := DefaultParams()
	n := runNet(t, "regenesis", func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
		n.Hon(opgen.Root, opgen.PK("rootKeys"))
		n.Hon(opgen.Root, opgen.PK("regen"))
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 2))
		n.Hon("A", opgen.PGrant(0, "U", opgen.Admin("t1"), 1, 8))
		for range 4 {
			n.Tick()
		}
	})
	for i := range n.Ops {
		if !n.Ops[i].Applied() {
			t.Fatalf("op %d refused: %v", i, n.Ops[i].Err)
		}
	}
	f := mustBuild(t, netBuildInput(t, n), &p)
	if got, want := carriedIDs(t, n, &f, &p), []int{0, 1, 2, 4}; !slices.Equal(got, want) {
		t.Fatalf("carried %v, want %v", got, want)
	}
	if len(f.Control.Ops) != 1 || len(f.Control.Regenesis) != 1 || f.Manifest.Regenesis != 1 {
		t.Fatalf("control: %d ops, %d Regenesis records", len(f.Control.Ops), len(f.Control.Regenesis))
	}
}

func fuzzLoad(t testing.TB, cfg opgen.LoadConfig) (*state.State, sliceSource, Bounds, []byte) {
	t.Helper()
	var src sliceSource
	var b Bounds
	st, err := opgen.Load(cfg, func(blk *opgen.Block) error {
		for _, tx := range blk.Txs {
			src = append(src, Entry{Height: blk.Height, Time: blk.Time, Tx: tx})
		}
		b = Bounds{Height: blk.Height, Time: blk.Time}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	doc := genesisDoc(t, []byte("writ-load"), st.State.Params(), []op.PubKey{opgen.NewEd25519("load/root").Pub}, 1,
		[]op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: opgen.NewEd25519("load/anchor").Pub}})
	return st.State, src, b, doc
}

func FuzzBuild(f *testing.F) {
	f.Add(uint64(1), uint8(0), uint16(300), uint8(5), uint16(0))
	f.Add(uint64(2), uint8(1), uint16(400), uint8(9), uint16(700))
	f.Add(uint64(3), uint8(1), uint16(120), uint8(1), uint16(3000))
	f.Fuzz(func(t *testing.T, seed uint64, mode uint8, ops uint16, block uint8, after uint16) {
		cfg := opgen.LoadConfig{Seed: seed, Mode: opgen.Mode(mode % 2), Nodes: 10 + int(ops%60), Ops: 40 + int(ops%460),
			BlockOps: 1 + int(block%16), P256: 7}
		st, src, b, doc := fuzzLoad(t, cfg)
		in := &Input{State: st, Height: b.Height, Time: b.Time, AnchorsPrev: stateAnchors(t, st), Genesis: doc, Source: src}
		if after > 0 {
			in.Height, in.Time = b.Height+1, b.Time+uint64(after)*10
		}
		p := smallParams()
		file := mustBuild(t, in, &p)
		want := file.Append(nil)
		again := *in
		again.Source, _ = revokesLast(src)
		if g, err := Build(&again, &p); err != nil || !bytes.Equal(g.Append(nil), want) {
			t.Fatalf("revokes placed last give another snapshot: %v", err)
		}
		again.Source = snapshotSource(t, st, &file, &p)
		if g, err := Build(&again, &p); err != nil || !bytes.Equal(g.Append(nil), want) {
			t.Fatalf("the snapshot's own operations give another snapshot: %v", err)
		}
	})
}

func TestBuildCarryNoAllocs(t *testing.T) {
	for _, mode := range []opgen.Mode{opgen.Growth, opgen.Churn} {
		in := loadBuildInput(t, mode, 500, 5000)
		var b Builder
		p := DefaultParams()
		if _, err := b.Build(in, &p); err != nil {
			t.Fatal(err)
		}
		bounds := Bounds{Height: in.Height, Time: in.Time}
		allocs := testing.AllocsPerRun(5, func() {
			if err := b.carry(in, bounds); err != nil {
				t.Fatal(err)
			}
		})
		if allocs != 0 {
			t.Fatalf("mode %d: %v allocations per index and closure", mode, allocs)
		}
	}
}

func TestBuilderIndexTxWithoutPages(t *testing.T) {
	p := DefaultParams()
	var b Builder
	if _, err := b.Build(netBuildInput(t, opgen.Run(opgen.Scenarios[0])), &p); err != nil {
		t.Fatal(err)
	}
	for i := range uint32(b.ix.Len()) {
		if b.ix.Op(i).Part != ControlPart && b.ix.Tx(i) != nil {
			t.Fatalf("op %d: a page operation of the builder's index has bytes", i)
		}
	}
}
