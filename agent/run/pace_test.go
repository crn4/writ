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

func TestNextRoundTakesTheEarlierOfRepublishAndBackoff(t *testing.T) {
	gap := 1500 * time.Millisecond
	for _, tc := range []struct {
		name                 string
		backoff, again, want time.Duration
	}{
		{name: "nothing asked", want: 0},
		{name: "only the backoff", backoff: 3 * time.Second, want: 3 * time.Second},
		{name: "only the republish, after the gap", again: 7 * time.Second, want: 7 * time.Second},
		{name: "only the republish, sooner than the gap", again: 200 * time.Millisecond, want: gap},
		{name: "a republish sooner than the backoff", backoff: 12 * time.Second, again: 7 * time.Second, want: 7 * time.Second},
		{name: "a backoff sooner than the republish", backoff: 3 * time.Second, again: 7 * time.Second, want: 3 * time.Second},
		{name: "a backoff sooner than the gap the republish waits", backoff: time.Second, again: 200 * time.Millisecond, want: time.Second},
	} {
		if got := nextRound(tc.backoff, tc.again, gap); got != tc.want {
			t.Fatalf("%s: the next round in %v, want %v", tc.name, got, tc.want)
		}
	}
}
