package opgen

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func TestScenarios(t *testing.T) {
	for _, sc := range Scenarios {
		t.Run(sc.Name, func(t *testing.T) {
			n := Run(sc)
			if len(n.Ops) != sc.Signed || n.Applied() != sc.Applied {
				for _, o := range n.Ops {
					t.Logf("op %d %s by %s at %d: %v", o.ID, o.K, o.By, o.Time, o.Err)
				}
				t.Fatalf("signed %d applied %d, want %d and %d", len(n.Ops), n.Applied(), sc.Signed, sc.Applied)
			}
			refused := Refusals[sc.Name]
			for _, o := range n.Ops {
				if want := refused[o.ID]; o.Err != want {
					t.Errorf("op %d %s by %s: got %v, want %v", o.ID, o.K, o.By, o.Err, want)
				}
			}
			for id := range refused {
				if id >= len(n.Ops) {
					t.Errorf("a refusal for op %d past the end", id)
				}
			}
			lim := n.S.Params().Limits
			for _, o := range n.Ops {
				if o.K == "regen" {
					continue
				}
				var e op.Envelope
				if err := e.Decode(o.Tx, &lim); err != nil && o.Applied() {
					t.Fatalf("op %d does not decode: %v", o.ID, err)
				}
			}
		})
	}
}

func run(t *testing.T, name string) *Net {
	t.Helper()
	sc, ok := ByName(name)
	if !ok {
		t.Fatalf("no scenario %s", name)
	}
	return Run(sc)
}

func (n *Net) era(t *testing.T, id int) (state.Era, bool) {
	t.Helper()
	e, ok := n.S.EraByRef(n.eraRef(id))
	if !ok {
		return state.Era{}, false
	}
	return n.S.Era(e), true
}

func TestScenarioStates(t *testing.T) {
	cases := []struct {
		name  string
		check func(t *testing.T, n *Net) bool
	}{
		{"sAdoptLateSubj", func(t *testing.T, n *Net) bool {
			k, _ := n.S.KeyByID(n.identity("A"))
			return n.S.Key(k).RevokedAt == At(3)
		}},
		{"sPrevExtended", func(t *testing.T, n *Net) bool {
			u, _ := n.era(t, 3)
			b, _ := n.S.EraByRef(n.eraRef(2))
			a, _ := n.era(t, 0)
			return u.Issuer == b && a.Term == At(6)
		}},
		{"sTwoAdopts", func(t *testing.T, n *Net) bool {
			u, ok := n.era(t, 2)
			return ok && u.Issuer == state.NoEra
		}},
		{"sAdoptSubj", func(t *testing.T, n *Net) bool {
			a, ok := n.era(t, 0)
			return ok && a.ClosedAt == At(3)
		}},
		{"sInvalidCreate", func(t *testing.T, n *Net) bool {
			_, ok := n.era(t, 2)
			return !ok
		}},
		{"sPrevWide", func(t *testing.T, n *Net) bool { return n.SubjectKey("U") == "T1" && n.T == 7 }},
		{"seedWide", func(t *testing.T, n *Net) bool { return n.T == 7 }},
		{"sRootRotated", func(t *testing.T, n *Net) bool { return n.RootKey() == "r2" }},
		{"sLiveKey", func(t *testing.T, n *Net) bool { return n.RootKey() == "r2" }},
		{"sDeadKey", func(t *testing.T, n *Net) bool { return n.RootKey() == "r2" }},
		{"sOldChain", func(t *testing.T, n *Net) bool { return n.Chain() == 2 }},
		{"sExtended", func(t *testing.T, n *Net) bool {
			u, ok := n.era(t, 1)
			return ok && u.Term == At(7)
		}},
		{"sShortExtend", func(t *testing.T, n *Net) bool {
			a, ok := n.era(t, 0)
			return ok && a.Term == At(8)
		}},
		{"sSubjExpired", func(t *testing.T, n *Net) bool {
			a, ok := n.era(t, 0)
			k, _ := n.S.KeyByID(n.identity("A"))
			return ok && a.ClosedAt == At(3) && n.S.Key(k).RevokedAt == At(3)
		}},
		{"sEarlyRevoke", func(t *testing.T, n *Net) bool {
			lim := n.S.Params().Limits
			var e op.Envelope
			if err := e.Decode(n.Ops[1].Tx, &lim); err != nil {
				return false
			}
			r := e.Op.Body.RevokeEra.Era
			return r.Author == n.Ops[2].Author && r.Counter == n.Ops[2].Counter
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.check(t, run(t, tc.name)) {
				t.Fatal("the state differs from the model's")
			}
		})
	}
}

func TestScenariosDeterministic(t *testing.T) {
	for _, sc := range Scenarios {
		a, b := Run(sc), Run(sc)
		if a.S.AppHash() != b.S.AppHash() {
			t.Fatalf("%s: two runs differ", sc.Name)
		}
		for i := range a.Ops {
			if string(a.Ops[i].Tx) != string(b.Ops[i].Tx) {
				t.Fatalf("%s: op %d differs between runs", sc.Name, i)
			}
		}
	}
}
