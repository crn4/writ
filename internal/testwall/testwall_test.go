package testwall

import (
	"testing"
	"time"
)

func TestSteppingMovesOnlyOnceStepped(t *testing.T) {
	w := &Stepping{}
	if d := w.Now().Sub(time.Now()); d > time.Minute || d < -time.Minute {
		t.Fatalf("an unstepped clock off by %v", d)
	}
	w.Step(time.Hour)
	a := w.Now()
	b := w.Now()
	if b.Sub(a) < time.Hour || a.Sub(time.Now()) < time.Hour-time.Minute {
		t.Fatalf("a clock stepped by an hour read %v then %v", a, b)
	}
	if r := w.Renew(); r == nil || r.Now().Sub(time.Now()) > time.Minute {
		t.Fatal("a renewed clock is not at the real time")
	}
	var none *Stepping
	if none.Clock() != nil || none.Renew() != nil {
		t.Fatal("no clock gave a clock")
	}
	none.Step(time.Hour)
}
