package fresh

import "testing"

func TestRuleRefusal(t *testing.T) {
	trust := ruleParams.Trust
	cases := []struct {
		name   string
		h      *Heard
		anchor uint64
		want   Refusal
	}{
		{"counted", heard(1, 5, 1150, 250), 1150, RefusedNone},
		{"older than LAG by the anchor's clock", heard(1, 5, 1150, 250), 1171, RefusedLag},
		{"block older than the trusting period", &Heard{Anchor: anchorID(1), Height: 6, HeadTime: 1000, Time: 1001 + trust, Clock: 250}, 1001 + trust, RefusedHeadAge},
		{"not newer than the grant", heard(1, 4, 1300, 400), 1300, RefusedHeight},
		{"below the reference by more than eps", heard(1, 5, 1150, 291), 1150, RefusedReference},
		{"past the trusting period of the grant", heard(1, 6, 1000+trust, 100+trust), 1000 + trust, RefusedTrust},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := newRuleRun(t, 1)
			if !x.round(100, heard(1, 5, 1000, 100)) {
				t.Fatal("the first round failed")
			}
			before := x.r.Refusal(c.h, x.boot, c.anchor)
			counted := x.r.Answer(c.h, x.boot, c.anchor)
			if counted != (c.want == RefusedNone) || before != c.want {
				t.Fatalf("counted %v, refusal %d before the answer, want %d", counted, before, c.want)
			}
			if !counted {
				if got := x.r.Refusal(c.h, x.boot, c.anchor); got != c.want {
					t.Fatalf("refusal %d after the answer, want %d", got, c.want)
				}
			}
		})
	}
}
