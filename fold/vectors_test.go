package fold_test

import (
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/state"
)

func TestAnchorSetVectors(t *testing.T) {
	runVectors(t, opgen.AnchorVectors())
}

func TestAssertVectors(t *testing.T) {
	runVectors(t, opgen.AssertVectors())
}

func runVectors(t *testing.T, vs []opgen.Vector) {
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			st, err := state.New(&v.Genesis)
			if err != nil {
				t.Fatal(err)
			}
			c := fold.NewReplica(st, fold.Ed25519P256{}, opgen.Start)
			for _, b := range v.Setup {
				errs := make([]error, len(b.Txs))
				if _, err := c.Replay(b.Txs, b.Time, errs); err != nil {
					t.Fatal(err)
				}
				for i, err := range errs {
					if err != nil {
						t.Fatalf("setup op %d at height %d: %v", i, b.Height, err)
					}
				}
			}
			txs := make([][]byte, 0, len(v.Lead)+1)
			for _, l := range v.Lead {
				txs = append(txs, l.Tx)
			}
			txs = append(txs, v.Probe)
			errs := make([]error, len(txs))
			if _, err := c.Replay(txs, v.Time, errs); err != nil {
				t.Fatal(err)
			}
			for i, l := range v.Lead {
				if errs[i] != l.Err {
					t.Fatalf("op %d before the probe: %v, want %v", i, errs[i], l.Err)
				}
			}
			if got := errs[len(txs)-1]; got != v.Fold {
				t.Fatalf("fold: %v, want %v", got, v.Fold)
			}
			for _, b := range v.After {
				errs := make([]error, len(b.Txs))
				if _, err := c.Replay(b.Txs, b.Time, errs); err != nil {
					t.Fatal(err)
				}
				for i, err := range errs {
					if err != nil {
						t.Fatalf("op %d after the probe at height %d: %v", i, b.Height, err)
					}
				}
			}
		})
	}
}
