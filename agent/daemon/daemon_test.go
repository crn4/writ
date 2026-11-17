package daemon

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/roster/rostertest"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

type world struct {
	mu      sync.Mutex
	hold    chan struct{}
	parked  chan struct{}
	events  []string
	fresh   bool
	due     bool
	asked   []uint64
	steps   []step
	gen     uint64
	planErr error
	anchErr error
	applErr error
	rndErr  error
}

type step struct {
	more    bool
	err     error
	staleBy bool
}

func (w *world) Step(ctx context.Context) (bool, error) {
	if _, ok := ctx.Deadline(); !ok {
		return false, errors.New("a step without a budget")
	}
	w.mu.Lock()
	hold, parked := w.hold, w.parked
	w.mu.Unlock()
	if hold != nil {
		if parked != nil {
			close(parked)
			w.mu.Lock()
			w.parked = nil
			w.mu.Unlock()
		}
		select {
		case <-hold:
		case <-ctx.Done():
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.steps) == 0 {
		return false, nil
	}
	s := w.steps[0]
	w.steps = w.steps[1:]
	w.events = append(w.events, "step")
	if s.staleBy {
		w.fresh = false
	}
	return s.more, s.err
}

func (w *world) Due(applied uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, applied)
	return w.due
}
func (w *world) Fresh() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.fresh
}

func (w *world) Round(context.Context, []fresh.Anchor, func() uint64) (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, "round")
	w.due = false
	return w.rndErr == nil, w.rndErr
}

func (w *world) Height() uint64 { return 1 }

func (w *world) Anchors() ([]fresh.Anchor, error) { return nil, w.anchErr }

func (w *world) Generation() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.gen
}

func (w *world) Plan() (Plan, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, "plan")
	if w.planErr != nil {
		return Plan{}, w.planErr
	}
	return Plan{Config: &dataplane.Config{}}, nil
}

func (w *world) Apply(Plan) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, "apply")
	return 0, w.applErr
}

func (w *world) Stale() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.events = append(w.events, "stale")
}

func (w *world) Sweep() {}

func (w *world) daemon(t *testing.T) *Daemon[Plan] {
	t.Helper()
	d, err := New(Config{Tick: time.Second, Sweep: time.Second, Step: time.Second}, w, w, w, w, w, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	w.events = nil
	return d
}

func (w *world) tick(t *testing.T, d *Daemon[Plan]) error {
	t.Helper()
	return d.Tick(context.Background())
}

func (w *world) expect(t *testing.T, want ...string) {
	t.Helper()
	if !slices.Equal(w.events, want) {
		t.Fatalf("events %v, want %v", w.events, want)
	}
	w.events = nil
}

var errBroken = errors.New("broken")

func TestDaemon(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(t *testing.T, w *world, d *Daemon[Plan])
	}{
		{"stale node installs nothing", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.tick(t, d)
			w.expect(t)
		}},
		{"fresh node installs its plan once per table", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.tick(t, d)
			w.tick(t, d)
			w.expect(t, "plan", "apply")
			w.gen++
			w.tick(t, d)
			w.expect(t, "plan", "apply")
		}},
		{"lapsed freshness tears the tunnel down and a fresh one reinstalls it", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.tick(t, d)
			w.fresh = false
			w.tick(t, d)
			w.tick(t, d)
			w.fresh = true
			w.tick(t, d)
			w.expect(t, "plan", "apply", "stale", "plan", "apply")
		}},
		{"freshness lapsing during a catch-up tears down before the next step", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.tick(t, d)
			w.steps = []step{{more: true, staleBy: true}, {more: true}, {}}
			w.tick(t, d)
			w.expect(t, "plan", "apply", "step", "stale", "step", "step")
		}},
		{"a node out of force or not enrolled has a stale tunnel", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.tick(t, d)
			w.gen++
			w.planErr = dataplane.ErrNotInForce
			if err := w.tick(t, d); err != nil {
				t.Fatal(err)
			}
			w.tick(t, d)
			w.gen++
			w.planErr = ErrNotEnrolled
			w.tick(t, d)
			w.gen++
			w.planErr = nil
			w.tick(t, d)
			w.expect(t, "plan", "apply", "plan", "stale", "plan", "plan", "apply")
		}},
		{"a failed plan stops the daemon with the tunnel down", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.tick(t, d)
			w.gen++
			w.planErr = errBroken
			if err := w.tick(t, d); !errors.Is(err, errBroken) {
				t.Fatalf("got %v", err)
			}
			w.expect(t, "plan", "apply", "plan", "stale")
		}},
		{"a failed install stops the daemon", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.applErr = errBroken
			if err := w.tick(t, d); !errors.Is(err, errBroken) {
				t.Fatalf("got %v", err)
			}
			w.applErr = nil
			w.tick(t, d)
			w.expect(t, "plan", "apply", "stale", "plan", "apply")
		}},
		{"a fatal follower error stops the daemon with the tunnel down", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.tick(t, d)
			w.steps = []step{{err: follow.ErrDiverged}}
			if err := w.tick(t, d); !errors.Is(err, follow.ErrDiverged) {
				t.Fatalf("got %v", err)
			}
			w.expect(t, "plan", "apply", "step", "stale")
		}},
		{"a transient follower error goes on", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.steps = []step{{more: true, err: errBroken}, {}}
			if err := w.tick(t, d); err != nil {
				t.Fatal(err)
			}
			w.expect(t, "step", "plan", "apply")
		}},
		{"a due round runs after the catch-up", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.due = true
			w.steps = []step{{}}
			w.tick(t, d)
			w.expect(t, "step", "round")
		}},
		{"a failed round is retried with the applied height only once caught up", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.steps = []step{{more: true, err: errBroken}}
			w.tick(t, d)
			w.steps = []step{{}}
			w.tick(t, d)
			if len(w.asked) != 2 || w.asked[0] != 0 || w.asked[1] != 1 {
				t.Fatalf("asked with %v", w.asked)
			}
		}},
		{"unreadable anchors stop the daemon", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh, w.due = true, false
			w.tick(t, d)
			w.due, w.anchErr = true, errBroken
			if err := w.tick(t, d); !errors.Is(err, errBroken) {
				t.Fatalf("got %v", err)
			}
			w.expect(t, "plan", "apply", "stale")
		}},
		{"a watchdog drop is torn down again by the loop", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.tick(t, d)
			d.drop.Store(true)
			w.fresh = false
			w.tick(t, d)
			w.expect(t, "plan", "apply", "stale")
		}},
		{"a cancelled context tears down", func(t *testing.T, w *world, d *Daemon[Plan]) {
			w.fresh = true
			w.tick(t, d)
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			if err := d.Tick(ctx); !errors.Is(err, context.Canceled) {
				t.Fatalf("got %v", err)
			}
			w.expect(t, "plan", "apply", "stale")
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &world{}
			c.run(t, w, w.daemon(t))
		})
	}
}

func TestWatchdogWhileFollowerHangs(t *testing.T) {
	w := &world{fresh: true}
	d, err := New(Config{Tick: 10 * time.Millisecond, Sweep: time.Hour, Step: time.Hour}, w, w, w, w, w, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	seen := func(event string, n int) bool {
		w.mu.Lock()
		defer w.mu.Unlock()
		k := 0
		for _, e := range w.events {
			if e == event {
				k++
			}
		}
		return k >= n
	}
	wait := func(what string, ok func() bool) {
		t.Helper()
		for start := time.Now(); !ok(); time.Sleep(time.Millisecond) {
			if time.Since(start) > 2*time.Second {
				t.Fatal(what)
			}
		}
	}
	wait("never applied", func() bool { return seen("apply", 1) })
	release, parked := make(chan struct{}), make(chan struct{})
	w.mu.Lock()
	w.hold, w.parked, w.events = release, parked, nil
	w.mu.Unlock()
	<-parked
	w.mu.Lock()
	w.fresh = false
	w.mu.Unlock()
	wait("a hung follower kept a stale tunnel up", func() bool { return seen("stale", 1) })
	close(release)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestStatusAndCalls(t *testing.T) {
	w := &world{fresh: true}
	d := w.daemon(t)
	if st := d.Status(); st.Up || st.Fresh {
		t.Fatalf("status before a tick: %+v", st)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	ran := false
	if err := d.Do(ctx, func() { ran = true }); err != nil || !ran {
		t.Fatalf("call: %v %v", ran, err)
	}
	w.mu.Lock()
	w.steps = []step{{}}
	w.mu.Unlock()
	if err := d.Do(ctx, func() {}); err != nil {
		t.Fatal(err)
	}
	w.mu.Lock()
	left := len(w.steps)
	w.mu.Unlock()
	if left != 1 {
		t.Fatal("a call made the loop step the follower")
	}
	if st := d.Status(); !st.Up || !st.Fresh || st.Height != 1 {
		t.Fatalf("status after a tick: %+v", st)
	}
	cancel()
	<-done
	stopped, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if err := d.Do(stopped, func() {}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("call on a stopped daemon: %v", err)
	}
}

func TestStatusError(t *testing.T) {
	errRound := errors.New("round failed")
	w := &world{fresh: true}
	d := w.daemon(t)
	for _, c := range []struct {
		name  string
		step  error
		round error
		due   bool
		want  []string
	}{
		{"clean", nil, nil, true, nil},
		{"the follower fails", errBroken, nil, false, []string{"broken"}},
		{"the round fails too", errBroken, errRound, true, []string{"broken", "round failed"}},
		{"the follower recovers, no round", nil, nil, false, []string{"round failed"}},
		{"the round passes", nil, nil, true, nil},
	} {
		w.mu.Lock()
		w.steps, w.rndErr, w.due = []step{{err: c.step}}, c.round, c.due
		w.mu.Unlock()
		if err := w.tick(t, d); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := d.Status().Err; got != strings.Join(c.want, "\n") {
			t.Fatalf("%s: error %q, want %q", c.name, got, c.want)
		}
	}
}

func TestNewRefuses(t *testing.T) {
	w := &world{}
	for _, c := range []Config{{Sweep: time.Second, Step: time.Second}, {Tick: time.Second, Step: time.Second}, {Tick: time.Second, Sweep: time.Second}} {
		if _, err := New(c, w, w, w, w, w, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrConfig) {
			t.Fatalf("%+v: got %v", c, err)
		}
	}
	if _, err := New(Config{Tick: time.Second, Sweep: time.Second, Step: time.Second}, nil, w, w, w, w, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrConfig) {
		t.Fatalf("nil source: got %v", err)
	}
	if _, err := NewLedger(nil, op.KeyID{}, 5, noChoice{}); !errors.Is(err, ErrConfig) {
		t.Fatalf("got %v", err)
	}
}

type noChoice struct{}

func (noChoice) Choice() ([]dataplane.Choice, uint64) { return nil, 0 }

func (w *world) applies() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, e := range w.events {
		if e == "apply" {
			n++
		}
	}
	return n
}

func TestWakeRebuildsAtOnce(t *testing.T) {
	w := &world{fresh: true}
	d, err := New(Config{Tick: time.Hour, Sweep: time.Hour, Step: time.Second}, w, w, w, w, w, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	defer func() { cancel(); <-done }()
	if err := d.Do(ctx, func() {}); err != nil || w.applies() != 1 {
		t.Fatalf("first tick: %v, %d applies", err, w.applies())
	}
	d.Wake()
	if err := d.Do(ctx, func() {}); err != nil || w.applies() != 1 {
		t.Fatalf("a wake without a change rebuilt: %v, %d applies", err, w.applies())
	}
	w.mu.Lock()
	w.gen++
	w.mu.Unlock()
	d.Wake()
	d.Wake()
	deadline := time.Now().Add(5 * time.Second)
	for w.applies() != 2 && time.Now().Before(deadline) {
		if err := d.Do(ctx, func() {}); err != nil {
			t.Fatal(err)
		}
	}
	if w.applies() != 2 {
		t.Fatalf("a wake after a change did not rebuild before the tick: %d applies", w.applies())
	}
}

type counted struct{ gen uint64 }

func (c *counted) Choice() ([]dataplane.Choice, uint64) { return nil, c.gen }

func TestLedgerGenerationFollowsChoice(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ledger")
	root, fresh := anchortest.Key(t, "root"), anchortest.Key(t, "fresh")
	gen := genesis.Genesis{ChainID: "writ-test", Time: 1700000000, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(anchortest.Pub(&root))},
		Anchors:  []genesis.Anchor{{Validator: strings.Repeat("00", 32), Freshness: genesis.KeyOf(anchortest.Pub(&fresh))}}}
	if err := ledger.Init(dir, &gen); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	c := &counted{}
	s, err := NewLedger(l, op.KeyID{1}, 5, c)
	if err != nil {
		t.Fatal(err)
	}
	g := s.Generation()
	if s.Generation() != g {
		t.Fatal("the generation moved without a change")
	}
	c.gen++
	if s.Generation() == g {
		t.Fatal("a changed choice left the generation")
	}
}

func TestLedgerGenerationFollowsTheRules(t *testing.T) {
	rc := rostertest.New(t, "a")
	l := rc.Ledger(t, t.TempDir())
	s, err := NewLedger(l, op.KeyID{1}, 5, &counted{})
	if err != nil {
		t.Fatal(err)
	}
	T := l.Time() + 20
	rc.Schedule(t, l, 1, T)
	for _, c := range []struct {
		name  string
		at    uint64
		moves bool
	}{
		{"an empty block before T", T - 1, false},
		{"the first block at T", T, true},
		{"an empty block after T", T + 1, false},
	} {
		g := s.Generation()
		rc.EmptyAt(t, l, c.at)
		if moved := s.Generation() != g; moved != c.moves {
			t.Fatalf("%s: the generation moved: %v", c.name, moved)
		}
	}
}

type admitter struct {
	w     *world
	ready chan struct{}
}

func (a *admitter) Ready() <-chan struct{} { return a.ready }

func (a *admitter) Admit() {
	a.w.mu.Lock()
	defer a.w.mu.Unlock()
	a.w.events = append(a.w.events, "admit")
}

func (a *admitter) Clear() {
	a.w.mu.Lock()
	defer a.w.mu.Unlock()
	a.w.events = append(a.w.events, "clear")
}

func TestAdmitter(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(t *testing.T, w *world, d *Daemon[Plan], a *admitter)
	}{
		{"introductions are taken before the follower steps", func(t *testing.T, w *world, d *Daemon[Plan], a *admitter) {
			w.fresh = true
			w.steps = []step{{}}
			w.tick(t, d)
			w.expect(t, "admit", "step", "plan", "apply")
		}},
		{"a stale node takes no introductions and clears its members", func(t *testing.T, w *world, d *Daemon[Plan], a *admitter) {
			w.fresh = true
			w.tick(t, d)
			w.fresh = false
			w.tick(t, d)
			w.expect(t, "admit", "plan", "apply", "clear", "stale", "clear")
		}},
		{"a node out of force clears its members", func(t *testing.T, w *world, d *Daemon[Plan], a *admitter) {
			w.fresh = true
			w.tick(t, d)
			w.gen++
			w.planErr = dataplane.ErrNotInForce
			w.tick(t, d)
			w.expect(t, "admit", "plan", "apply", "admit", "plan", "clear", "stale")
		}},
		{"a watchdog drop clears the members", func(t *testing.T, w *world, d *Daemon[Plan], a *admitter) {
			w.fresh = true
			w.tick(t, d)
			d.drop.Store(true)
			w.fresh = false
			w.tick(t, d)
			w.expect(t, "admit", "plan", "apply", "stale", "clear", "clear", "clear")
		}},
		{"a ready registry is admitted and installed without a step", func(t *testing.T, w *world, d *Daemon[Plan], a *admitter) {
			w.fresh = true
			w.tick(t, d)
			w.steps = []step{{}}
			w.gen++
			if err := d.Admitted(); err != nil {
				t.Fatal(err)
			}
			w.expect(t, "admit", "plan", "apply", "admit", "plan", "apply")
			w.fresh = false
			if err := d.Admitted(); err != nil {
				t.Fatal(err)
			}
			w.expect(t)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := &world{}
			d := w.daemon(t)
			a := &admitter{w: w, ready: make(chan struct{}, 1)}
			d.SetAdmitter(a)
			c.run(t, w, d, a)
		})
	}
}

func TestReadyRunsTheAdmitter(t *testing.T) {
	w := &world{fresh: true}
	d, err := New(Config{Tick: time.Hour, Sweep: time.Hour, Step: time.Second}, w, w, w, w, w, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	a := &admitter{w: w, ready: make(chan struct{}, 1)}
	d.SetAdmitter(a)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	defer func() { cancel(); <-done }()
	if err := d.Do(ctx, func() {}); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		w.mu.Lock()
		defer w.mu.Unlock()
		n := 0
		for _, e := range w.events {
			if e == "admit" {
				n++
			}
		}
		return n
	}
	before := count()
	a.ready <- struct{}{}
	deadline := time.Now().Add(5 * time.Second)
	for count() == before && time.Now().Before(deadline) {
		d.Do(ctx, func() {})
	}
	if count() == before {
		t.Fatal("a ready registry was not admitted")
	}
}
