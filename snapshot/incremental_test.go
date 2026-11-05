package snapshot

import (
	"bytes"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

type chronicle struct {
	genesis state.Genesis
	doc     []byte
	src     sliceSource
}

func (c *chronicle) stateAt(t testing.TB, h uint64) *state.State {
	t.Helper()
	st, err := state.New(&c.genesis)
	if err != nil {
		t.Fatal(err)
	}
	st.Commit()
	chain := fold.NewReplica(st, fold.Ed25519P256{}, opgen.Start)
	for i := 0; i < len(c.src) && c.src[i].Height <= h; {
		j := i
		var txs [][]byte
		for ; j < len(c.src) && c.src[j].Height == c.src[i].Height; j++ {
			txs = append(txs, c.src[j].Tx)
		}
		errs := make([]error, len(txs))
		if _, err := chain.Replay(txs, c.src[i].Time, errs); err != nil {
			t.Fatal(err)
		}
		for _, err := range errs {
			if err != nil {
				t.Fatalf("height %d: an applied operation is refused on replay: %v", c.src[i].Height, err)
			}
		}
		i = j
	}
	return st
}

func (c *chronicle) input(t testing.TB, st *state.State, b Bounds, src Source) *Input {
	t.Helper()
	return &Input{State: st, Height: b.Height, Time: b.Time, AnchorsPrev: stateAnchors(t, st), Genesis: c.doc, Source: src}
}

func (c *chronicle) incremental(t testing.TB, final *state.State, prev, at Bounds, p *Params) {
	t.Helper()
	full := mustBuild(t, c.input(t, final, at, c.src), p)
	st := c.stateAt(t, prev.Height)
	var before sliceSource
	for _, e := range c.src {
		if e.Height <= prev.Height {
			before = append(before, e)
		}
	}
	old := mustBuild(t, c.input(t, st, prev, before), p)
	src := snapshotSource(t, st, &old, p)
	for _, e := range c.src {
		if e.Height > prev.Height {
			src = append(src, e)
		}
	}
	got, err := Build(c.input(t, final, at, src), p)
	if err != nil {
		t.Fatalf("from the snapshot at %d: %v", prev.Height, err)
	}
	if !bytes.Equal(got.Append(nil), full.Append(nil)) {
		t.Fatalf("from the snapshot at %d: %d carried, from the history: %d", prev.Height, got.Manifest.OpsCount, full.Manifest.OpsCount)
	}
}

func (c *chronicle) splits() []Bounds {
	var out []Bounds
	for i, e := range c.src {
		if i+1 == len(c.src) || c.src[i+1].Height != e.Height {
			out = append(out, Bounds{Height: e.Height, Time: e.Time})
		}
	}
	return out
}

func netChronicle(t testing.TB, n *opgen.Net) *chronicle {
	t.Helper()
	in := netBuildInput(t, n)
	return &chronicle{genesis: state.Genesis{ChainID: opgen.GenesisChainID(), Params: n.S.Params(), RootKeys: []op.PubKey{n.Keys.Get("r1").Pub},
		Threshold: 1, Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: n.Keys.Get("f1").Pub}}}, doc: in.Genesis,
		src: in.Source.(sliceSource)}
}

func miniChronicle(m *miniNet) *chronicle {
	prm := params.Default()
	prm.NotAfterWindow, prm.OrphanWindow, prm.Quarantine = opgen.Unit, opgen.Orph*opgen.Unit, opgen.Unit
	return &chronicle{genesis: state.Genesis{ChainID: miniChainID, Params: prm, RootKeys: []op.PubKey{m.keys.Get("r1").Pub}, Threshold: 1,
		Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: m.keys.Get("f1").Pub}}}, doc: m.doc, src: m.src}
}

func TestBuildIncremental(t *testing.T) {
	p := smallParams()
	t.Run("scenarios", func(t *testing.T) {
		for _, sc := range opgen.Scenarios {
			n := opgen.Run(sc)
			if regenesis(n) {
				continue
			}
			c := netChronicle(t, n)
			in := netBuildInput(t, n)
			at := Bounds{Height: in.Height, Time: in.Time}
			for _, prev := range c.splits() {
				c.incremental(t, n.S, prev, at, &p)
			}
		}
	})
	t.Run("loads", func(t *testing.T) {
		for _, mode := range []opgen.Mode{opgen.Growth, opgen.Churn} {
			ls := loadInput(t, mode, 200, 3000)
			c := &chronicle{genesis: state.Genesis{ChainID: []byte("writ-load"), Params: ls.st.Params(),
				RootKeys: []op.PubKey{opgen.NewEd25519("load/root").Pub}, Threshold: 1,
				Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: opgen.NewEd25519("load/anchor").Pub}}}, doc: ls.in.doc,
				src: sliceSource(ls.in.entries)}
			splits := c.splits()
			for _, i := range []int{len(splits) / 4, len(splits) / 2, 3 * len(splits) / 4, len(splits) - 2} {
				c.incremental(t, ls.st, splits[i], ls.in.bounds, &p)
			}
		}
	})
	for _, tc := range []struct {
		name string
		run  func(m *miniNet) int
	}{
		{"an Adopt after the snapshot relies on a Revoke before it", func(m *miniNet) int {
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 10)
			u := m.grant("A1", a, "U1", "u", enrollT1, 9)
			m.do("", -1, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, false)
			prev := len(m.src)
			b := m.grant("", -1, "B1", "b", opgen.Admin("t1"), 10)
			m.do("B1", b, op.KindAdopt, func(bd *op.Body) { bd.Adopt = op.Adopt{Eras: refs(m.refs[u]), Facts: noFacts()} }, nil, false)
			return prev
		}},
		{"an Adopt of a fact relies on the Revoke of its expired basis's issuer", func(m *miniNet) int {
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 20)
			u := m.grant("A1", a, "U1", "u", enrollT1, 3)
			n := m.enroll("U1", u, "n1")
			m.do("", -1, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, false)
			m.grant("", -1, "Z1", "z", enrollT1, 20)
			prev := len(m.src)
			b := m.grant("", -1, "B1", "b", opgen.Admin("t1"), 20)
			m.do("B1", b, op.KindAdopt, func(bd *op.Body) {
				bd.Adopt = op.Adopt{Eras: refs(), Facts: factRefs(op.FactRef{Author: m.refs[n].Author, Counter: m.refs[n].Counter})}
			}, nil, false)
			return prev
		}},
		{"a guard dead at the snapshot signs a proof Revoke after it", func(m *miniNet) int {
			m.grant("", -1, "G1", "g", enrollT1, 2)
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 20, "G1")
			u := m.grant("A1", a, "U1", "u", enrollT1, 20)
			m.tm += 2
			prev := len(m.src)
			m.do("G1", -1, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, false)
			b := m.grant("", -1, "B1", "b", opgen.Admin("t1"), 20)
			m.do("B1", b, op.KindAdopt, func(bd *op.Body) { bd.Adopt = op.Adopt{Eras: refs(m.refs[u]), Facts: noFacts()} }, nil, false)
			return prev
		}},
		{"newest era alive and older expired before the snapshot, guard named after", func(m *miniNet) int {
			m.grant("", -1, "G1", "g", enrollT1, 1)
			m.tm += 2
			m.grant("", -1, "G1", "", enrollT1, 20)
			m.grant("", -1, "Z1", "z", enrollT1, 20)
			prev := len(m.src)
			m.grant("", -1, "A1", "a", opgen.Admin("t1"), 20, "G1")
			return prev
		}},
		{"guard named before the snapshot with its newest era dead at it", func(m *miniNet) int {
			m.grant("", -1, "G1", "g", enrollT1, 2)
			m.grant("", -1, "A1", "a", opgen.Admin("t1"), 20, "G1")
			m.tm += 3
			m.grant("", -1, "Z1", "z", enrollT1, 20)
			prev := len(m.src)
			m.grant("", -1, "Z2", "z2", enrollT1, 20)
			return prev
		}},
		{"guard's second Grant before the snapshot, proof Revoke and third Grant after", func(m *miniNet) int {
			m.grant("", -1, "G1", "g", enrollT1, 20)
			a := m.grant("", -1, "A1", "a", opgen.Admin("t1"), 20, "G1")
			u := m.grant("A1", a, "U1", "u", enrollT1, 20)
			m.grant("", -1, "G1", "", enrollT1, 20)
			m.grant("", -1, "Z1", "z", enrollT1, 20)
			prev := len(m.src)
			m.do("G1", -1, op.KindRevokeEra, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: m.refs[a]} }, nil, false)
			m.grant("", -1, "G1", "", enrollT1, 20)
			b := m.grant("", -1, "B1", "b", opgen.Admin("t1"), 20)
			m.do("B1", b, op.KindAdopt, func(bd *op.Body) { bd.Adopt = op.Adopt{Eras: refs(m.refs[u]), Facts: noFacts()} }, nil, false)
			return prev
		}},
		{"a guard whose only era died before the snapshot cannot be named after it", func(m *miniNet) int {
			m.grant("", -1, "G1", "g", enrollT1, 1)
			m.tm += 5
			m.grant("", -1, "Z1", "z", enrollT1, 20)
			prev := len(m.src)
			gs, err := op.NewSubjects(m.keys.Get("G1").ID)
			if err != nil {
				m.t.Fatal(err)
			}
			m.do("", -1, op.KindGrant, func(b *op.Body) {
				b.Grant = op.Grant{Subject: m.keys.Get("A1").Pub, Label: []byte("a"), Caps: opgen.Caps(opgen.Admin("t1")), NodeLimit: 4,
					DeviceLimit: 4, FactLimit: 16, Term: opgen.At(m.tm + 20), Guards: gs}
			}, []string{"A1"}, true)
			m.src = m.src[:len(m.src)-1]
			m.grant("", -1, "A1", "a", opgen.Admin("t1"), 20, "Z1")
			return prev
		}},
		{"a guard whose newest Grant is dead while an older era is alive cannot be named after the snapshot", func(m *miniNet) int {
			m.grant("", -1, "G1", "g", enrollT1, 20)
			m.grant("", -1, "G1", "", enrollT1, 1)
			m.tm += 3
			m.grant("", -1, "Z1", "z", enrollT1, 20)
			prev := len(m.src)
			gs, err := op.NewSubjects(m.keys.Get("G1").ID)
			if err != nil {
				m.t.Fatal(err)
			}
			m.do("", -1, op.KindGrant, func(b *op.Body) {
				b.Grant = op.Grant{Subject: m.keys.Get("A1").Pub, Label: []byte("a"), Caps: opgen.Caps(opgen.Admin("t1")), NodeLimit: 4,
					DeviceLimit: 4, FactLimit: 16, Term: opgen.At(m.tm + 20), Guards: gs}
			}, []string{"A1"}, true)
			m.src = m.src[:len(m.src)-1]
			m.grant("", -1, "A1", "a", opgen.Admin("t1"), 20, "Z1")
			return prev
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newMiniNet(t)
			prev := tc.run(m)
			c := miniChronicle(m)
			last := m.src[prev-1]
			c.incremental(t, m.st, Bounds{Height: last.Height, Time: last.Time}, Bounds{Height: m.height + 1, Time: opgen.At(m.tm + 1)}, &p)
		})
	}
}

func regenesis(n *opgen.Net) bool {
	for i := range n.Ops {
		if n.Ops[i].K == "regen" {
			return true
		}
	}
	return false
}
