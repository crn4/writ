package snapshot

import (
	"bytes"
	"errors"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func relabeled(t *testing.T, n *opgen.Net, i int, label, subject string) []byte {
	e := decodeTx(t, n.Ops[i].Tx)
	o := e.Op
	o.Body.Grant.Label = []byte(label)
	return signedBy(&o, []*opgen.Key{n.Keys.Get("r1")}, n.Keys.Get(subject))
}

func swappedLabels(t *testing.T, n *opgen.Net) *forged {
	t.Helper()
	fresh := opgen.NewNet()
	chain := fold.NewReplica(fresh.S, fold.Ed25519P256{}, opgen.Start)
	txs := [][]byte{relabeled(t, n, 0, "b", "A1"), relabeled(t, n, 1, "a", "B1")}
	for i := 2; i < len(n.Ops); i++ {
		txs = append(txs, n.Ops[i].Tx)
	}
	for i, tx := range txs {
		errs := []error{nil}
		if _, err := chain.Replay([][]byte{tx}, opgen.At(n.Ops[i].Time), errs); err != nil || errs[0] != nil {
			t.Fatalf("forged replay %d: %v %v", i, err, errs[0])
		}
	}
	fx := newForged(t, n, nil)
	fx.st, fx.src = fresh.S, fx.src[2:]
	return fx
}

func labelOf(st *state.State, n *opgen.Net, key string) string {
	k, _ := st.KeyByID(n.Keys.Get(key).ID)
	return string(st.Bytes(st.Key(k).Label))
}

func carries(res *Result, tx []byte) bool {
	for i := range uint32(res.Index.Len()) {
		if bytes.Equal(res.Index.Tx(i), tx) {
			return true
		}
	}
	return false
}

func TestVerifyIntroducingGrants(t *testing.T) {
	p := DefaultParams()
	admin := opgen.Admin("t1")
	live := netOf(t, func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 2))
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 2))
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 60))
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 60))
		n.T += 20
		n.Hon("A", opgen.PEnroll(2, "A", "n1"))
		n.Hon("B", opgen.PEnroll(3, "B", "n2"))
		applied(t, n)
	})
	dead := netOf(t, func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 2))
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 2))
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "U", admin, 2, 60))
		n.T += 20
		applied(t, n)
	})
	for _, c := range []struct {
		name string
		n    *opgen.Net
		want error
		kind RecordKind
	}{
		{"labels swapped, later Grants carried before the introducing ones", live, ErrOpKey, 0},
		{"labels swapped on subjects with no era in force", dead, ErrRecordOps, RecordSubject},
	} {
		t.Run(c.name, func(t *testing.T) {
			honest := newForged(t, c.n, nil)
			b, tr, err := honest.snapshot(&p)
			if err != nil {
				t.Fatal(err)
			}
			res, err := Verify(b, &tr, &p)
			if err != nil {
				t.Fatalf("honest refused: %v", err)
			}
			if !carries(res, c.n.Ops[0].Tx) || !carries(res, c.n.Ops[1].Tx) {
				t.Fatal("honest snapshot lacks an introducing Grant")
			}
			fx := swappedLabels(t, c.n)
			if labelOf(fx.st, c.n, "A1") != "b" || labelOf(fx.st, c.n, "B1") != "a" {
				t.Fatal("labels not swapped")
			}
			b, tr, err = fx.snapshot(&p)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Verify(b, &tr, &p)
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			var re *RecordError
			if c.kind != 0 && (!errors.As(err, &re) || re.Kind != c.kind) {
				t.Fatalf("got %v, want a record of kind %d", err, c.kind)
			}
		})
	}
}

func TestVerifyLabelReusedAfterQuarantine(t *testing.T) {
	p := DefaultParams()
	admin := opgen.Admin("t1")
	n := netOf(t, func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 40))
		n.Hon("A", opgen.PEnroll(0, "", "n1"))
		n.Hon(opgen.Root, revokeSubj("A"))
		n.T += 1
		applied(t, n)
	})
	fx := newForged(t, n, nil)
	fresh := opgen.NewNet()
	chain := fold.NewReplica(fresh.S, fold.Ed25519P256{}, opgen.Start)
	for _, s := range n.Ops {
		errs := []error{nil}
		if _, err := chain.Replay([][]byte{s.Tx}, opgen.At(s.Time), errs); err != nil || errs[0] != nil {
			t.Fatalf("replay: %v %v", err, errs[0])
		}
	}
	fx.st = fresh.S
	c := opgen.NewEd25519("reuser")
	tx := fx.craft(opgen.Root, state.NoEra, op.KindGrant, grantBody(c, "a", admin, 2, fx.T+30*opgen.Unit), c)
	errs := []error{nil}
	if _, err := chain.Replay([][]byte{tx}, fx.T, errs); err != nil || errs[0] != nil {
		t.Fatalf("reuse refused by the fold: %v %v", err, errs[0])
	}
	fx.insert(Entry{Height: fx.H, Time: fx.T, Tx: tx})
	fx.next()
	ni := netInput(t, fx.full)
	in := &Input{State: fx.st, Height: fx.H, Time: fx.T, AnchorsPrev: stateAnchors(t, fx.st), Genesis: ni.doc, Regenesis: ni.regens, Source: fx.src}
	f, err := Build(in, &p)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	b := f.Append(nil)
	tr := trustOf(&f, ni.doc)
	res, err := Verify(b, &tr, &p)
	if err != nil {
		t.Fatalf("honest reuse refused: %v", err)
	}
	if !carries(res, n.Ops[0].Tx) || !carries(res, tx) {
		t.Fatal("an introducing Grant of a label's holders is not carried")
	}
}

func TestVerifyLaterGrantDropped(t *testing.T) {
	p := DefaultParams()
	admin := opgen.Admin("t1")
	n := netOf(t, func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 60))
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 60))
		n.T += 5
		applied(t, n)
	})
	b, tr, err := newForged(t, n, nil).drop(1).snapshot(&p)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(b, &tr, &p)
	var re *RecordError
	if !errors.Is(err, ErrRecordOps) || !errors.As(err, &re) || re.Kind != RecordEra {
		t.Fatalf("got %v, want an era without its Grant refused", err)
	}
}

func TestVerifyAdoptPrevGrantDropped(t *testing.T) {
	p := DefaultParams()
	admin := opgen.Admin("t1")
	enroll := []opgen.Cap{{Act: "enroll", Area: "t1"}}
	n := netOf(t, func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", admin, 2, 10))
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", admin, 2, 10))
		n.Hon("B", opgen.PGrant(2, "U", enroll, 1, 9))
		n.Thief("A", 1, "", opgen.PX("adoptEra", 0, 3))
	})
	fx := newForged(t, n, nil)
	b, tr, err := fx.force(4, 0).edit(closeAt(fx, 2, 3)).drop(2).snapshot(&p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrRecordOps) && !errors.Is(err, ErrOrphan) {
		t.Fatalf("got %v, want the Adopt's former basis without its Grant refused", err)
	}
}
