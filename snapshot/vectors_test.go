package snapshot

import (
	"errors"
	"slices"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

var vectorErrs = map[opgen.Snap]error{
	opgen.SnapTimeline:   ErrTimeline,
	opgen.SnapControlSig: ErrControlSig,
	opgen.SnapOpKey:      ErrOpKey,
	opgen.SnapOpRight:    ErrOpRight,
	opgen.SnapLimitNow:   ErrLimitNow,
	opgen.SnapControlEnd: ErrControlEnd,
	opgen.SnapOpAuthor:   ErrOpAuthor,
}

func TestAnchorSetVectors(t *testing.T) {
	runVectors(t, opgen.AnchorVectors())
}

func TestAssertVectors(t *testing.T) {
	runVectors(t, opgen.AssertVectors())
}

func TestAssertCarriedBeforeItsNode(t *testing.T) {
	p := DefaultParams()
	var v opgen.Vector
	for _, x := range opgen.AssertVectors() {
		if x.Name == "a tag before its node's era is revoked" {
			v = x
		}
	}
	if v.Probe == nil {
		t.Fatal("no vector a tag before its node's era is revoked")
	}
	b, tr, _ := vectorSnapshot(t, &v, &p, func(src sliceSource) sliceSource {
		probe := slices.IndexFunc(src, func(e Entry) bool { return slices.Equal(e.Tx, v.Probe) })
		node := probe - 1
		e := src[probe]
		e.Height, e.Time = src[node].Height, src[node].Time
		src = slices.Delete(src, probe, probe+1)
		return slices.Insert(src, node, e)
	})
	if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrOpRight) {
		t.Fatalf("a tag carried before its node is created: %v", err)
	}
}

func runVectors(t *testing.T, vs []opgen.Vector) {
	p := DefaultParams()
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			if v.Snap == opgen.SnapNotExpressible {
				if v.Why == "" {
					t.Fatal("a vector not expressible in a snapshot without a reason")
				}
				t.Skip(v.Why)
			}
			b, tr, st := vectorSnapshot(t, &v, &p, nil)
			if v.Fold == nil && !v.Unapplied && st.AppHash() != foldedState(t, &v).AppHash() {
				t.Fatal("the probe forced into the state differs from the probe the fold applies")
			}
			r, err := Verify(b, &tr, &p)
			if v.Snap == opgen.SnapAccept {
				if err != nil {
					t.Fatalf("snapshot: %v, want accepted", err)
				}
				if r.State.AppHash() != r.Manifest.AppHash || !slices.Equal(r.State.Control().Anchors, st.Control().Anchors) {
					t.Fatal("the verified state differs from the state with the probe")
				}
				return
			}
			want, ok := vectorErrs[v.Snap]
			if !ok {
				t.Fatalf("no snapshot error for verdict %d", v.Snap)
			}
			if c := st.Control(); v.Snap == opgen.SnapTimeline && !state.AnchorsSound(c.Anchors, func(k state.KID) bool { return st.Key(k).Role == state.RoleFreshness }, max(c.AppVersion, c.Next)) {
				want = state.ErrRecord
			}
			if !errors.Is(err, want) {
				t.Fatalf("snapshot: %v, want %v", err, want)
			}
		})
	}
}

func vectorSnapshot(t *testing.T, v *opgen.Vector, p *Params, edit func(src sliceSource) sliceSource) ([]byte, Trust, *state.State) {
	t.Helper()
	st, err := state.New(&v.Genesis)
	if err != nil {
		t.Fatal(err)
	}
	st.Commit()
	chain := fold.NewReplica(st, fold.Ed25519P256{}, opgen.Start)
	var src sliceSource
	replay := func(h, tm uint64, txs [][]byte, want []error) {
		errs := make([]error, len(txs))
		if _, err := chain.Replay(txs, tm, errs); err != nil {
			t.Fatal(err)
		}
		for i, err := range errs {
			if err != want[i] {
				t.Fatalf("op %d at height %d: %v, want %v", i, h, err, want[i])
			}
			if err == nil {
				src = append(src, Entry{Height: h, Time: tm, Tx: txs[i]})
			}
		}
	}
	for _, b := range v.Setup {
		replay(b.Height, b.Time, b.Txs, make([]error, len(b.Txs)))
	}
	if len(v.Lead) > 0 {
		txs, want := make([][]byte, len(v.Lead)), make([]error, len(v.Lead))
		for i, l := range v.Lead {
			txs[i], want[i] = l.Tx, l.Err
		}
		replay(v.Height, v.Time, txs, want)
	}
	if v.Unapplied {
		st.Touch(state.NoKey, decodeTx(t, v.Probe).Op.Counter, v.Time, false)
		st.Commit()
	} else {
		forceOp(t, st, v.Probe, v.Time, true)
	}
	src = append(src, Entry{Height: v.Height, Time: v.Time, Tx: v.Probe})
	h, tm := v.Height, v.Time
	for _, b := range v.After {
		for _, tx := range b.Txs {
			forceOp(t, st, tx, b.Time, true)
			src = append(src, Entry{Height: b.Height, Time: b.Time, Tx: tx})
		}
		h, tm = b.Height, b.Time
	}
	if edit != nil {
		src = edit(src)
	}
	g := &v.Genesis
	doc := genesisDoc(t, g.ChainID, g.Params, g.RootKeys, g.Threshold, g.Anchors)
	h, tm = h+1, tm+v.Later
	in := &Input{State: st, Height: h, Time: tm, AnchorsPrev: prevAnchors(t, st), Genesis: doc, Source: src}
	f, err := Build(in, p)
	if v.InControl || err != nil {
		raw := &snapInput{doc: doc, bounds: Bounds{Height: h, Time: tm}}
		for _, e := range src {
			probe := v.InControl && slices.Equal(e.Tx, v.Probe)
			if root, _, perr := op.PeekRoot(e.Tx); probe || perr == nil && root && control(decodeTx(t, e.Tx).Op.Kind) {
				raw.control = append(raw.control, e)
			} else {
				raw.entries = append(raw.entries, e)
			}
		}
		if f, err = raw.file(t, st, p); err != nil {
			t.Fatalf("a file around the probe: %v", err)
		}
	}
	return f.Append(nil), trustOf(&f, doc), st
}

func foldedState(t *testing.T, v *opgen.Vector) *state.State {
	t.Helper()
	st, err := state.New(&v.Genesis)
	if err != nil {
		t.Fatal(err)
	}
	st.Commit()
	chain := fold.NewReplica(st, fold.Ed25519P256{}, opgen.Start)
	blocks := append(slices.Clone(v.Setup), opgen.Block{Height: v.Height, Time: v.Time})
	last := &blocks[len(blocks)-1]
	for _, l := range v.Lead {
		last.Txs = append(last.Txs, l.Tx)
	}
	last.Txs = append(last.Txs, v.Probe)
	blocks = append(blocks, v.After...)
	for _, b := range blocks {
		errs := make([]error, len(b.Txs))
		if _, err := chain.Replay(b.Txs, b.Time, errs); err != nil {
			t.Fatal(err)
		}
	}
	st.Commit()
	return st
}
