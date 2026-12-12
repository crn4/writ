package fresh

import (
	"bytes"
	"testing"
	"time"

	"github.com/crn4/writ/op"
)

var ruleParams = RuleParams{TTL: 300, Eps: 40, Lag: 20, Window: 86400, PPM: 100, Trust: 30 * 86400}

func anchorID(i byte) op.KeyID { return op.KeyID{i} }

func weights(n int) []Weight {
	w := make([]Weight, n)
	for i := range w {
		w[i] = Weight{Anchor: anchorID(byte(i + 1)), Power: 1}
	}
	return w
}

type ruleRun struct {
	t    *testing.T
	r    *Rule
	boot BootID
	set  []Weight
}

func newRuleRun(t *testing.T, n int) *ruleRun {
	r, err := NewRule(ruleParams, RuleState{})
	if err != nil {
		t.Fatal(err)
	}
	return &ruleRun{t: t, r: r, boot: BootID{1}, set: weights(n)}
}

func heard(a byte, height, pt, clock uint64) *Heard {
	return &Heard{Anchor: anchorID(a), Height: height, HeadTime: pt, Time: pt, Clock: clock}
}

func (x *ruleRun) round(clock uint64, hs ...*Heard) bool {
	var newest *Heard
	for _, h := range hs {
		if x.r.Answer(h, x.boot, h.Time) && (newest == nil || h.Height > newest.Height || h.Height == newest.Height && h.Time > newest.Time) {
			newest = h
		}
	}
	return x.r.Round(clock, x.boot, x.set, newest)
}

func TestRuleFirstStartAndCoverage(t *testing.T) {
	x := newRuleRun(t, 4)
	if x.round(100, heard(1, 5, 1000, 100)) || x.r.Fresh(100, x.boot) {
		t.Fatal("one anchor of four covered the set")
	}
	if !x.round(110, heard(2, 5, 1010, 110)) || !x.r.Fresh(110, x.boot) || x.r.Left(110, x.boot) != 300 {
		t.Fatal("two anchors of four did not cover")
	}
	if now := x.r.Now(200, x.boot, 0); now != 1100 {
		t.Fatalf("now %d", now)
	}
}

func TestRuleSmallThenOld(t *testing.T) {
	x := newRuleRun(t, 4)
	x.round(100, heard(1, 5, 1000, 100))
	old := heard(4, 6, 1000, 100+20*3600)
	if x.r.Answer(old, x.boot, old.Time) {
		t.Fatal("a faulty anchor's old pulse passed against the reference of an uncovered honest answer")
	}
}

func TestRuleOldPulseAfterGrant(t *testing.T) {
	x := newRuleRun(t, 1)
	x.round(100, heard(1, 5, 1000, 100))
	for _, c := range []struct {
		name string
		h    *Heard
		ok   bool
	}{
		{"fresh", heard(1, 5, 1150, 250), true},
		{"within eps", heard(1, 5, 1150, 290), true},
		{"past eps", heard(1, 5, 1150, 291), false},
		{"lower height", heard(1, 4, 1300, 400), false},
	} {
		if got := x.r.Answer(c.h, x.boot, c.h.Time); got != c.ok {
			t.Fatalf("%s: counted %v", c.name, got)
		}
	}
}

func TestRuleAnswerBounds(t *testing.T) {
	x := newRuleRun(t, 1)
	stale := heard(1, 5, 1000, 100)
	if x.r.Answer(stale, x.boot, 1021) {
		t.Fatal("a pulse older than LAG by its anchor's clock counted")
	}
	if !x.r.Answer(stale, x.boot, 1020) {
		t.Fatal("a pulse LAG old by its anchor's clock did not count")
	}
	far := &Heard{Anchor: anchorID(1), Height: 6, HeadTime: 1000, Time: 1000 + ruleParams.Trust + 1, Clock: 101}
	if x.r.Answer(far, x.boot, far.Time) {
		t.Fatal("a pulse for a head older than P counted")
	}
}

func TestRuleTrustingPeriod(t *testing.T) {
	x := newRuleRun(t, 1)
	x.round(100, heard(1, 5, 1000, 100))
	x.boot = BootID{2}
	late := &Heard{Anchor: anchorID(1), Height: 9, HeadTime: 1000 + ruleParams.Trust, Time: 1000 + ruleParams.Trust, Clock: 5}
	if x.r.Answer(late, x.boot, late.Time) || !x.r.Human() {
		t.Fatal("a walk past P from the last grant did not need a human")
	}
}

func TestRuleRatchetHoldsNow(t *testing.T) {
	x := newRuleRun(t, 4)
	x.round(100, heard(1, 5, 1000, 100), heard(2, 5, 1000, 100))
	base := x.r.Now(100, x.boot, 0)
	clock := uint64(100)
	for range 50 {
		clock += 20_000
		s := x.r.score(clock)
		pt := uint64(int64(clock) + s)
		x.r.Answer(heard(4, 5, pt, clock), x.boot, pt)
	}
	if now := x.r.Now(clock, x.boot, 0); now < base+(clock-100) {
		t.Fatalf("a faulty anchor alone pulled now down to %d (honest projection %d)", now, base+clock-100)
	}
}

func TestRuleReboot(t *testing.T) {
	x := newRuleRun(t, 1)
	x.round(100, heard(1, 5, 1000, 100))
	x.boot = BootID{2}
	if x.r.Fresh(110, x.boot) {
		t.Fatal("fresh across a reboot")
	}
	if now := x.r.Now(10, x.boot, 1500); now != 1500 {
		t.Fatalf("before the boot's first grant now is %d, want the pulse", now)
	}
	if !x.round(10, heard(1, 6, 1500, 10)) || x.r.Now(10, x.boot, 0) != 1500 {
		t.Fatal("the first round after a reboot did not grant")
	}
}

func TestRuleSlowClockNow(t *testing.T) {
	x := newRuleRun(t, 1)
	x.round(0, heard(1, 5, 1000, 0))
	if now := x.r.Now(1_000_000, x.boot, 0); now != 1000+1_000_000+100 {
		t.Fatalf("now %d", now)
	}
}

func TestRuleStateRoundTrip(t *testing.T) {
	x := newRuleRun(t, 2)
	x.round(100, heard(1, 5, 1000, 100), heard(2, 5, 990, 100))
	s := x.r.State()
	b := s.Append(nil)
	got, err := DecodeRuleState(b)
	if err != nil || !bytes.Equal(got.Append(nil), b) {
		t.Fatalf("round trip: %v", err)
	}
	if _, err := DecodeRuleState(append(b, 0)); err == nil {
		t.Fatal("trailing byte accepted")
	}
	r2, _ := NewRule(ruleParams, got)
	if r2.Now(200, x.boot, 0) != x.r.Now(200, x.boot, 0) {
		t.Fatal("a restart changed now")
	}
}

func TestRuleDecayAndReplacement(t *testing.T) {
	x := newRuleRun(t, 1)
	x.round(0, heard(1, 5, 1000, 0))
	far := uint64(1_000_000)
	lagging := heard(1, 5, 1000+far-60, far)
	if !x.r.Answer(lagging, x.boot, lagging.Time) {
		t.Fatal("an honest answer within the decay allowance did not count")
	}
	if got := x.r.State().Ref.Offset; got != offset(lagging.Time, far) {
		t.Fatalf("the reference was not replaced by an answer at its decayed score: %d", got)
	}
}

func TestRuleCoverageWindow(t *testing.T) {
	x := newRuleRun(t, 4)
	x.round(100, heard(1, 5, 1000, 100))
	late := 100 + ruleParams.Window + 1
	h := heard(2, 5, 1000+late-100, late)
	if x.round(late, h) {
		t.Fatal("an answer older than W still covered")
	}
}

func TestRuleRebootDropsRecords(t *testing.T) {
	x := newRuleRun(t, 4)
	x.round(100, heard(1, 5, 1000, 100))
	x.boot = BootID{2}
	if x.round(5, heard(2, 5, 1010, 5)) {
		t.Fatal("a record from the previous boot covered")
	}
}

func TestRuleSameHeadOtherBoot(t *testing.T) {
	x := newRuleRun(t, 1)
	x.round(100, heard(1, 5, 1000, 100))
	if !x.r.Answer(heard(1, 5, 1000, 110), x.boot, 1000) {
		t.Fatal("the same head and time on the same boot did not count")
	}
	x.boot = BootID{2}
	if x.r.Answer(heard(1, 5, 1000, 5), x.boot, 1000) {
		t.Fatal("the same head and time counted on another boot")
	}
}

func TestRuleLateAnswerRaisesTheReference(t *testing.T) {
	cases := []struct {
		name   string
		late   uint64
		honest bool
	}{
		{"on time", 0, true},
		{"late within eps", ruleParams.Eps, true},
		{"late past eps", ruleParams.Eps + 1, false},
		{"late by an hour of sleep", 3600, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			x := newRuleRun(t, 1)
			if !x.round(100, heard(1, 5, 1000, 100)) {
				t.Fatal("the first round failed")
			}
			late := heard(1, 5, 1100+c.late, 200)
			if !x.r.Answer(late, x.boot, late.Time) {
				t.Fatal("the rule refused an answer whose clock was read before the request")
			}
			for _, at := range []uint64{300, 3900} {
				h := heard(1, 5, 900+at, at)
				if got := x.r.Answer(h, x.boot, h.Time); got != c.honest {
					t.Fatalf("an honest answer at clock %d counted %v after one late by %d s", at, got, c.late)
				}
			}
		})
	}
}

func TestOverThird(t *testing.T) {
	for _, c := range []struct {
		got, total uint64
		ok         bool
	}{
		{0, 0, false}, {1, 0, false}, {0, 1, false}, {1, 1, true}, {1, 2, true}, {1, 3, false}, {2, 3, true}, {1, 4, false}, {2, 4, true}, {2, 6, false}, {3, 6, true},
	} {
		if OverThird(c.got, c.total) != c.ok {
			t.Errorf("%d of %d", c.got, c.total)
		}
	}
}

func TestAnsweredBound(t *testing.T) {
	for _, c := range []struct{ timeout, want time.Duration }{
		{time.Second, 3 * time.Second}, {1500 * time.Millisecond, 4 * time.Second}, {5 * time.Second, 7 * time.Second}, {time.Millisecond, 3 * time.Second},
	} {
		if got := Answered(c.timeout); got != c.want {
			t.Fatalf("timeout %v: %v, want %v", c.timeout, got, c.want)
		}
	}
}
