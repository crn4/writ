package fresh

import (
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
)

func cloneRule(r *Rule) *Rule {
	c := *r
	c.s.Counted = slices.Clone(r.s.Counted)
	return &c
}

func TestRuleRefusalMatchesAnswer(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	trust := ruleParams.Trust
	seen := map[Refusal]int{}
	heardAt := func(clock uint64) (*Heard, BootID, uint64) {
		h := &Heard{Anchor: anchorID(byte(1 + rng.IntN(3))), Height: uint64(1 + rng.IntN(6)), Clock: clock}
		h.Time = uint64(int64(1000+clock) + int64(rng.IntN(121)) - 60)
		if rng.IntN(8) == 0 {
			h.Time += trust
		}
		h.HeadTime = h.Time
		if rng.IntN(10) == 0 {
			h.HeadTime = h.Time - trust - 1
		}
		return h, BootID{byte(1 + rng.IntN(2))}, h.Time + uint64(rng.IntN(31))
	}
	for range 3000 {
		r, err := NewRule(ruleParams, RuleState{})
		if err != nil {
			t.Fatal(err)
		}
		clock := uint64(100)
		for range rng.IntN(12) {
			clock += uint64(rng.IntN(400))
			h, boot, ac := heardAt(clock)
			var newest *Heard
			if r.Answer(h, boot, ac) {
				newest = h
			}
			if rng.IntN(2) == 0 {
				r.Round(clock, boot, weights(3), newest)
			}
		}
		for range 8 {
			h, boot, ac := heardAt(clock + uint64(rng.IntN(600)))
			if g := r.State().Grant; g.OK && rng.IntN(3) == 0 {
				h.Height, h.Time, h.HeadTime, ac = g.Height, g.Time, g.Time, g.Time
			}
			probe := cloneRule(r)
			before := r.Refusal(h, boot, ac)
			if !reflect.DeepEqual(r, probe) {
				t.Fatalf("Refusal changed the rule: %+v, was %+v", r.State(), probe.State())
			}
			after := cloneRule(r)
			counted := after.Answer(h, boot, ac)
			if counted != (before == RefusedNone) {
				t.Fatalf("Answer counted %v, Refusal %d: state %+v, heard %+v, boot %v, anchor clock %d", counted, before, r.State(), h, boot, ac)
			}
			if !counted && after.Refusal(h, boot, ac) != before {
				t.Fatalf("Refusal %d before the answer, %d after it", before, after.Refusal(h, boot, ac))
			}
			seen[before]++
		}
	}
	for k := RefusedNone; k <= RefusedTrust; k++ {
		if seen[k] == 0 {
			t.Fatalf("no case of refusal %d among %v", k, seen)
		}
	}
}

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
		{"below the grant and below the reference", heard(1, 4, 1150, 291), 1150, RefusedHeight},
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
