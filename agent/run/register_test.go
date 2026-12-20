package run

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"
)

type registerRun struct {
	attempts []time.Duration
	acked    time.Duration
}

func simulateRegistrations(learned, horizon time.Duration) registerRun {
	const (
		gap      = 1500 * time.Millisecond
		interval = time.Minute
		timeout  = 5 * time.Second
	)
	via := netip.MustParseAddrPort("192.0.2.1:26662")
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r := registrar{gap: gap, max: interval}
	var out registerRun
	out.acked = -1
	var answer time.Time
	acked := false
	round := start
	attempt := func(now time.Time, vias []netip.AddrPort) {
		for range vias {
			out.attempts = append(out.attempts, now.Sub(start))
			if learned >= 0 && now.Sub(start) >= learned {
				answer, acked = now, true
			} else {
				answer, acked = now.Add(timeout), false
			}
		}
	}
	for now := start; now.Sub(start) < horizon; {
		next := round
		if !answer.IsZero() && answer.Before(next) {
			next = answer
		}
		if at, ok := r.wake(); ok && at.Before(next) {
			next = at
		}
		now = next
		switch {
		case !answer.IsZero() && !answer.After(now):
			answer = time.Time{}
			r.done(via, acked, now)
			if acked && out.acked < 0 {
				out.acked = now.Sub(start)
			}
		case !round.After(now):
			attempt(now, r.round([]netip.AddrPort{via}, now))
			round = round.Add(interval)
		default:
			attempt(now, r.due(now))
		}
	}
	return out
}

func TestRegistrationRetriedUntilTheRelayKnowsTheNode(t *testing.T) {
	for _, learned := range []time.Duration{0, 500 * time.Millisecond, 3 * time.Second, 8 * time.Second} {
		run := simulateRegistrations(learned, 2*time.Minute)
		if run.acked < 0 || run.acked-learned > 7*time.Second {
			t.Fatalf("a relay that learned the node %v after the first registration acked at %v (attempts %v)", learned, run.acked, run.attempts)
		}
	}
	run := simulateRegistrations(3*time.Second, 5*time.Minute)
	for _, at := range run.attempts[2:] {
		if at%time.Minute != 0 {
			t.Fatalf("a registration after the ack outside a round at %v (attempts %v)", at, run.attempts)
		}
	}
}

func TestDeadRelayCostsOneExtraRegistrationPerRound(t *testing.T) {
	run := simulateRegistrations(-1, 30*time.Minute)
	first := 0
	for _, at := range run.attempts {
		if at < time.Minute {
			first++
		}
	}
	if first > 7 {
		t.Fatalf("%d registrations to a dead relay in the first minute: %v", first, run.attempts)
	}
	for m := 10; m < 30; m++ {
		n := 0
		for _, at := range run.attempts {
			if at >= time.Duration(m)*time.Minute && at < time.Duration(m+1)*time.Minute {
				n++
			}
		}
		if n > 2 {
			t.Fatalf("%d registrations to a dead relay in minute %d: %v", n, m, run.attempts)
		}
	}
}

func TestRegistrationsFollowTheRelayList(t *testing.T) {
	r1, r2 := netip.MustParseAddrPort("192.0.2.1:26662"), netip.MustParseAddrPort("192.0.2.2:26662")
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r := registrar{gap: time.Second, max: time.Minute}
	if due := r.round([]netip.AddrPort{r1, r2}, now); !slices.Equal(due, []netip.AddrPort{r1, r2}) {
		t.Fatalf("a round registers on %v", due)
	}
	if due := r.round([]netip.AddrPort{r1, r2}, now); len(due) != 0 {
		t.Fatalf("a registration in flight is started again: %v", due)
	}
	r.done(r1, false, now)
	r.done(r2, true, now)
	if at, ok := r.wake(); !ok || at != now.Add(time.Second) {
		t.Fatalf("next registration at %v %v", at, ok)
	}
	r.round([]netip.AddrPort{r2}, now)
	r.done(r2, true, now)
	if _, ok := r.wake(); ok {
		t.Fatal("a relay that left the list is registered again")
	}
	r.done(r1, false, now)
	if _, ok := r.wake(); ok {
		t.Fatal("an answer from a relay that left the list brought it back")
	}
	r.round(nil, now)
	if len(r.list) != 0 {
		t.Fatalf("a node that may not register keeps %d relays", len(r.list))
	}
}

type fakeRelay struct {
	mu       sync.Mutex
	known    bool
	attempts []time.Time
}

func (f *fakeRelay) register(ctx context.Context, _ netip.AddrPort) error {
	f.mu.Lock()
	f.attempts = append(f.attempts, time.Now())
	known := f.known
	f.mu.Unlock()
	if known {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *fakeRelay) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.attempts)
}

func (f *fakeRelay) learn() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.known = true
}

func TestRegistrationsRetryBeforeTheNextRound(t *testing.T) {
	f := &fakeRelay{}
	g := registering{gap: 20 * time.Millisecond, max: time.Minute, timeout: 50 * time.Millisecond, register: f.register, log: slog.New(slog.DiscardHandler)}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	rounds := make(chan []netip.AddrPort, 1)
	wg.Go(func() { g.run(ctx, rounds, &wg) })
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the registrations did not stop with their context")
		}
	}
	defer stop()
	via := netip.MustParseAddrPort("192.0.2.1:26662")
	offer(rounds, []netip.AddrPort{via})
	time.Sleep(150 * time.Millisecond)
	f.learn()
	learned, n := time.Now(), f.count()
	for f.count() == n {
		if time.Since(learned) > 5*time.Second {
			t.Fatalf("no registration within 5 s after the relay learned the node (%d before)", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n < 2 {
		t.Fatalf("%d registrations before the relay learned the node, want the round and a retry", n)
	}
	time.Sleep(50 * time.Millisecond)
	acked := f.count()
	time.Sleep(300 * time.Millisecond)
	if got := f.count(); got != acked {
		t.Fatalf("%d registrations after the ack without a round", got-acked)
	}
	offer(rounds, []netip.AddrPort{via})
	for f.count() == acked {
		if time.Since(learned) > 5*time.Second {
			t.Fatal("a round after the ack did not register")
		}
		time.Sleep(5 * time.Millisecond)
	}
	f.mu.Lock()
	f.known = false
	f.mu.Unlock()
	offer(rounds, []netip.AddrPort{via})
	time.Sleep(10 * time.Millisecond)
	stop()
}
