package run

import (
	"testing"
	"time"
)

func TestRoundWaitsTheGapAfterThePrevious(t *testing.T) {
	end := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	gap := 1500 * time.Millisecond
	for _, tc := range []struct {
		name  string
		last  time.Time
		now   time.Time
		next  bool
		start bool
		wait  time.Duration
	}{
		{name: "a tick 0.4 s after a round", last: end, now: end.Add(400 * time.Millisecond), next: true, wait: 1100 * time.Millisecond},
		{name: "a tick right after a round", last: end, now: end, next: true, wait: gap},
		{name: "a tick far from the last round", last: end, now: end.Add(2 * time.Second), next: true, start: true},
		{name: "the moved round when it is due", last: end, now: end.Add(gap), next: true, start: true},
		{name: "the first round", now: end, next: true, start: true},
		{name: "no round asked", last: end, now: end.Add(100 * time.Millisecond)},
	} {
		start, wait := paced(tc.next, tc.last, gap, tc.now)
		if start != tc.start || wait != tc.wait {
			t.Fatalf("%s: start %v, wait %v; want %v, %v", tc.name, start, wait, tc.start, tc.wait)
		}
	}
}
