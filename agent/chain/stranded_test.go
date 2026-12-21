package chain

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
)

type noBlocks struct{}

func (noBlocks) Through(context.Context, int64, int64) (follow.Page, error) {
	return follow.Page{}, errors.New("no blocks")
}

func TestStrandedOnlyWhilePending(t *testing.T) {
	for _, tc := range []struct {
		name     string
		ledger   uint64
		root     int64
		stranded bool
	}{
		{"pending below the trusted block", 0, 2, true},
		{"trusted at the trusted block", 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := testLedger(t)
			for h := uint64(1); h <= tc.ledger; h++ {
				if err := l.Tick(h, testGenesis().Time+h); err != nil {
					t.Fatal(err)
				}
			}
			p, err := follow.NewPinned(l, follow.Trust{Height: tc.root}, []follow.Through{noBlocks{}}, time.Now, time.Hour, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			c := &Chain{Live: &Live{Pinned: p}, strandable: true, strandedPause: time.Minute, log: slog.New(slog.DiscardHandler), wall: time.Now}
			c.below.Store(true)
			if err := c.checkStranded(); err != nil || c.stopAt.IsZero() == tc.stranded {
				t.Fatalf("stop %v, want stranded %v: %v", c.stopAt, tc.stranded, err)
			}
		})
	}
}

func TestStrandedStopsAfterAPause(t *testing.T) {
	l := testLedger(t)
	p, err := follow.NewPinned(l, follow.Trust{Height: 2}, []follow.Through{noBlocks{}}, time.Now, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	now := start
	c := &Chain{Live: &Live{Pinned: p}, strandable: true, strandedPause: 2 * time.Second, log: slog.New(slog.DiscardHandler), wall: func() time.Time { return now }}
	c.below.Store(true)
	began := time.Now()
	if err := c.checkStranded(); err != nil || time.Since(began) > 100*time.Millisecond {
		t.Fatalf("the first stranded step took %v: %v", time.Since(began), err)
	}
	if d := c.stopAt.Sub(start); d < time.Second || d > 2*time.Second {
		t.Fatalf("the stop is %v after the first stranded step", d)
	}
	now = start.Add(900 * time.Millisecond)
	if err := c.checkStranded(); err != nil {
		t.Fatalf("a stranded step before the pause ran out: %v", err)
	}
	now = start.Add(2100 * time.Millisecond)
	if err := c.checkStranded(); !errors.Is(err, follow.ErrStranded) {
		t.Fatalf("a stranded step after the pause: %v", err)
	}
	c.strandable = false
	if _, at := c.Stranding(); at == 0 {
		t.Fatal("the status shows no stop while one is set")
	}
	if err := c.checkStranded(); err != nil || !c.stopAt.IsZero() {
		t.Fatalf("a step that is no longer stranded: %v, stop %v", err, c.stopAt)
	}
	if _, at := c.Stranding(); at != 0 {
		t.Fatalf("the status shows a stop at %d after the node is no longer stranded", at)
	}
	c.strandable = true
	now = start.Add(3 * time.Second)
	if err := c.checkStranded(); err != nil || c.stopAt.Before(now.Add(time.Second)) {
		t.Fatalf("a step stranded again: %v, stop %v", err, c.stopAt.Sub(now))
	}
	if fails, at := c.Stranding(); fails != 0 || at != c.stopAt.Unix() {
		t.Fatalf("the status shows %d failed attempts and a stop at %d, want %d", fails, at, c.stopAt.Unix())
	}
}

func TestStrandedKeepsItsStopWhenTheEvidenceGoes(t *testing.T) {
	l := testLedger(t)
	p, err := follow.NewPinned(l, follow.Trust{Height: 2}, []follow.Through{noBlocks{}}, time.Now, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	now := start
	c := &Chain{Live: &Live{Pinned: p}, strandable: true, strandedPause: 2 * time.Second, log: slog.New(slog.DiscardHandler), wall: func() time.Time { return now }}
	c.below.Store(true)
	if err := c.checkStranded(); err != nil || c.stopAt.IsZero() {
		t.Fatalf("no stop after the evidence: %v", err)
	}
	stop := c.stopAt
	c.below.Store(false)
	for _, at := range []time.Duration{500 * time.Millisecond, 900 * time.Millisecond} {
		now = start.Add(at)
		if err := c.checkStranded(); err != nil || !c.stopAt.Equal(stop) {
			t.Fatalf("a step without evidence moved the stop by %v: %v", c.stopAt.Sub(stop), err)
		}
	}
	now = stop
	if err := c.checkStranded(); !errors.Is(err, follow.ErrStranded) {
		t.Fatalf("a step at the stop without evidence: %v", err)
	}
}

func TestStrandedPause(t *testing.T) {
	base, most := 5*time.Minute, 4*time.Hour
	for _, tc := range []struct {
		fails int
		want  time.Duration
	}{
		{0, base},
		{1, 2 * base},
		{3, 8 * base},
		{5, 32 * base},
		{6, most},
		{40, most},
		{1 << 20, most},
	} {
		if got := strandedPause(base, most, tc.fails); got != tc.want {
			t.Errorf("after %d failed attempts the pause is %v, want %v", tc.fails, got, tc.want)
		}
	}
	if got := strandedPause(base, 0, 3); got != base {
		t.Errorf("without a ceiling the pause is %v, want %v", got, base)
	}
}

func TestBesideAfterARefusalWaitsForItsTerm(t *testing.T) {
	g := testGenesis()
	d := config.Default()
	p := Params{Anchors: []config.Anchor{{URL: "https://127.0.0.1:1"}}, Light: d.Light, Freshness: d.Freshness}
	var buf bytes.Buffer
	s, err := snapshotOf(&p, g, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "ledger")
	root := follow.Trust{Height: 5}
	if err := os.WriteFile(dir+".refused", []byte("5:"+hex.EncodeToString(root.Hash[:])+":"+strconv.FormatInt(int64(time.Hour), 10)+":"+strconv.FormatUint(fold.Rules, 10)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(dir+".refused", time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Beside(context.Background(), dir, root, 0, nil, nil); got != (Beside{Stranding: true}) || err != nil || !strings.Contains(buf.String(), "before that refusal's term ends") {
		t.Fatalf("a start beside the ledger after a refusal: %+v %v\n%s", got, err, buf.String())
	}
}

func TestBesideAfterACrashIsStrandable(t *testing.T) {
	g := testGenesis()
	d := config.Default()
	p := Params{Anchors: []config.Anchor{{URL: "https://127.0.0.1:1"}}, Light: d.Light, Freshness: d.Freshness}
	var buf bytes.Buffer
	s, err := snapshotOf(&p, g, slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "ledger")
	root := follow.Trust{Height: 5}
	if err := os.WriteFile(dir+".tried", []byte("5:"+hex.EncodeToString(root.Hash[:])+":2:true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Beside(context.Background(), dir, root, 0, nil, nil); got != (Beside{Stranding: true, Fails: 3}) || err != nil || !strings.Contains(buf.String(), "the last attempt to take a ledger from a snapshot did not finish") {
		t.Fatalf("a start beside the ledger after a crash: %+v %v\n%s", got, err, buf.String())
	}
}

func TestBesideWithAnUnreadableRecordIsStrandable(t *testing.T) {
	g := testGenesis()
	d := config.Default()
	p := Params{Anchors: []config.Anchor{{URL: "https://127.0.0.1:1"}}, Light: d.Light, Freshness: d.Freshness}
	s, err := snapshotOf(&p, g, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "ledger")
	if err := os.MkdirAll(filepath.Join(dir+".tried", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Beside(context.Background(), dir, follow.Trust{Height: 5}, 0, nil, nil); got.Replaced || !got.Stranding || err != nil {
		t.Fatalf("a start beside the ledger with a record it cannot read: %+v %v", got, err)
	}
}

func TestSnapshotTransportUsesTheWallClock(t *testing.T) {
	g := testGenesis()
	srv, asked := anchorOfTheGenesis(t, g.ChainID, http.StatusNotFound)
	for _, tc := range []struct {
		name    string
		ahead   time.Duration
		expired bool
	}{
		{"the clock right", 0, false},
		{"the clock two hours ahead", 2 * time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := config.Default()
			p := Params{Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness, Wall: func() time.Time { return time.Now().Add(tc.ahead) }}
			var buf bytes.Buffer
			s, err := snapshotOf(&p, g, slog.New(slog.NewTextHandler(&buf, nil)))
			if err != nil {
				t.Fatal(err)
			}
			s.Rounds = 1
			before := asked.Load()
			got, err := s.Beside(context.Background(), filepath.Join(t.TempDir(), "ledger"), follow.Trust{Height: 5}, 0, nil, nil)
			if err != nil || got != (Beside{Stranding: true, Fails: 1}) || (asked.Load() == before) != tc.expired || strings.Contains(buf.String(), "the clock may be ahead") != tc.expired {
				t.Fatalf("%+v after %d asks: %v\n%s", got, asked.Load()-before, err, buf.String())
			}
		})
	}
}

func TestAFirstStartWithoutASnapshotIsStrandable(t *testing.T) {
	g := testGenesis()
	srv, asked := anchorOfTheGenesis(t, g.ChainID, http.StatusNotFound)
	for _, tc := range []struct {
		name       string
		snapshot   bool
		strandable bool
	}{
		{"snapshots on", true, true},
		{"snapshots off", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gb, err := genesis.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			gen := filepath.Join(dir, "genesis.json")
			if err := os.WriteFile(gen, gb, 0o600); err != nil {
				t.Fatal(err)
			}
			d := config.Default()
			d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), tc.snapshot
			p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness}
			before := asked.Load()
			ch, err := Open(context.Background(), p, slog.New(slog.DiscardHandler))
			if err != nil || ch.strandable != tc.strandable || ch.fails != 0 || (asked.Load() > before) != tc.snapshot {
				t.Fatalf("strandable %v after %d asks: %v", ch != nil && ch.strandable, asked.Load()-before, err)
			}
		})
	}
}

func TestBesideFailedVerdict(t *testing.T) {
	settled := func(err error) error { return fmt.Errorf("%w: %w", follow.ErrSettled, err) }
	for _, tc := range []struct {
		name    string
		stopped bool
		err     error
		want    Beside
		fails   bool
	}{
		{"the swap could not be undone", false, ledger.ErrSwap, Beside{}, true},
		{"no term for a refusal", false, follow.ErrNoTerm, Beside{}, true},
		{"a stop", true, errors.Join(follow.ErrBusy, context.Canceled), Beside{}, false},
		{"a refusal within its term", false, follow.ErrRefused, Beside{Stranding: true, Fails: 3}, false},
		{"a refusal within its term after a crash", false, errors.Join(follow.ErrRefused, follow.ErrTried), Beside{Stranding: true, Fails: 3}, false},
		{"unknown rules", false, settled(follow.ErrUpgrade), Beside{Stranding: true, Fails: 3}, false},
		{"older than the trusting period", false, follow.ErrExpired, Beside{Stranding: true, Fails: 3}, false},
		{"another block from every anchor", false, follow.ErrRoot, Beside{Stranding: true, Fails: 3}, false},
		{"a skip after a crash", false, follow.ErrTried, Beside{Stranding: true, Fails: 3}, false},
		{"busy anchors", false, errors.Join(follow.ErrBusy, errors.New("429")), Beside{Stranding: true, Fails: 3}, false},
		{"no snapshot below the trusted block", false, follow.ErrNoSnapshot, Beside{Stranding: true, Fails: 3}, false},
		{"another block from one anchor", false, follow.ErrAnotherRoot, Beside{Stranding: true, Fails: 3}, false},
		{"blocks ahead of the clock", false, follow.ErrAhead, Beside{Stranding: true, Fails: 3}, false},
		{"a ledger that cannot be written", false, follow.ErrInstall, Beside{Stranding: true, Fails: 3}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Snapshot{Log: slog.New(slog.DiscardHandler)}
			got, err := s.besideFailed(tc.stopped, tc.err, 3, 1, follow.Trust{Height: 5})
			if got != tc.want || (err != nil) != tc.fails {
				t.Fatalf("%+v %v, want %+v", got, err, tc.want)
			}
		})
	}
}

func TestBesideFailedTellsWhenTheNextStartAsks(t *testing.T) {
	const held = "no snapshot is taken before the term of this refusal ends, "
	for _, tc := range []struct {
		name string
		once bool
		err  error
		want string
		not  string
	}{
		{"a phone, busy anchors", true, follow.ErrBusy, "below the trusted block, and the next start asks again", held},
		{"a phone, a ledger that cannot be written", true, follow.ErrInstall, "below the trusted block, and the next start asks again", held},
		{"a phone, blocks ahead of the clock", true, follow.ErrAhead, "below the trusted block, and the next start asks again", held},
		{"a phone, another block from every anchor", true, follow.ErrRoot, held + "and the first start after the term asks again", "the next start asks again"},
		{"a phone, older than the trusting period", true, follow.ErrExpired, held + "and the first start after the term asks again", "the next start asks again"},
		{"a node, another block from every anchor", false, follow.ErrRoot, held + "and the node stops", ""},
		{"a node, busy anchors", false, follow.ErrBusy, "below the trusted block, and the node stops", held},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			s := &Snapshot{Once: tc.once, Log: slog.New(slog.NewTextHandler(&buf, nil))}
			got, err := s.besideFailed(false, tc.err, 1, 1, follow.Trust{Height: 5})
			if err != nil || got != (Beside{Stranding: true, Fails: 1}) || !strings.Contains(buf.String(), tc.want) || tc.not != "" && strings.Contains(buf.String(), tc.not) {
				t.Fatalf("%+v %v\n%s", got, err, buf.String())
			}
		})
	}
}

func TestBesideRefusedOpenIsStrandable(t *testing.T) {
	g := testGenesis()
	srv, _ := anchorOfTheGenesis(t, g.ChainID, http.StatusNotFound)
	for _, tc := range []struct {
		name       string
		refused    bool
		strandable bool
	}{
		{"a refusal recorded for the trusted block", true, true},
		{"no refusal", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gb, err := genesis.Marshal(g)
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			gen := filepath.Join(dir, "genesis.json")
			if err := os.WriteFile(gen, gb, 0o600); err != nil {
				t.Fatal(err)
			}
			d := config.Default()
			d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 5, hex.EncodeToString(make([]byte, 32)), false
			d.Light.BesideRounds = 1
			p := Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness}
			if _, err := Open(context.Background(), p, slog.New(slog.DiscardHandler)); err != nil {
				t.Fatal(err)
			}
			if tc.refused {
				if err := os.WriteFile(filepath.Join(p.Dir, "ledger.refused"), []byte("5:"+hex.EncodeToString(make([]byte, 32))+":"+strconv.FormatInt(int64(time.Hour), 10)+":"+strconv.FormatUint(fold.Rules, 10)+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			p.Light.Snapshot = true
			ch, err := Open(context.Background(), p, slog.New(slog.DiscardHandler))
			if err != nil || ch.strandable != tc.strandable {
				t.Fatalf("strandable %v: %v", ch != nil && ch.strandable, err)
			}
		})
	}
}

type brokenBlocks struct{}

func (brokenBlocks) Through(context.Context, int64, int64) (follow.Page, error) {
	return follow.Page{}, ledger.ErrBroken
}

func TestStrandedClearsItsStopWhenRefused(t *testing.T) {
	l := testLedger(t)
	p, err := follow.NewPinned(l, follow.Trust{Height: 2}, []follow.Through{brokenBlocks{}}, time.Now, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	c := &Chain{Live: &Live{Pinned: p}, strandable: true, strandedPause: time.Hour, log: slog.New(slog.DiscardHandler), wall: func() time.Time { return now }}
	c.below.Store(true)
	if err := c.checkStranded(); err != nil {
		t.Fatal(err)
	}
	if _, at := c.Stranding(); at == 0 {
		t.Fatal("no stop after the evidence")
	}
	p.Climb(context.Background(), 2)
	if st, _ := p.Standing(); st != follow.Refused {
		t.Fatalf("the follower is %v", st)
	}
	if _, err := c.Step(context.Background()); err == nil {
		t.Fatal("a step of a refused follower")
	}
	if _, at := c.Stranding(); at != 0 {
		t.Fatalf("the status shows a stop at %d after the trusted block was refused", at)
	}
}

func TestARefusalHoldsForTheStrandedPause(t *testing.T) {
	d := config.Default()
	d.Light.StrandedPause, d.Light.StrandedPauseMax = config.Duration(3*time.Minute), config.Duration(time.Hour)
	p := Params{Anchors: []config.Anchor{{URL: "https://127.0.0.1:1"}}, Light: d.Light, Freshness: d.Freshness}
	s, err := snapshotOf(&p, testGenesis(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	for fails, want := range []time.Duration{3 * time.Minute, 6 * time.Minute, 12 * time.Minute, 24 * time.Minute, 48 * time.Minute, time.Hour, time.Hour} {
		if got := s.Term(fails); got != want {
			t.Errorf("after %d failed attempts the term is %v, want %v", fails, got, want)
		}
	}
}

func TestBesideAfterARefusalTermTriesWithTheStrandedPause(t *testing.T) {
	g := testGenesis()
	srv, asked := anchorOfTheGenesis(t, g.ChainID, http.StatusNotFound)
	d := config.Default()
	d.Light.SnapshotFor, d.Light.Timeout = config.Duration(time.Second), config.Duration(5*time.Second)
	d.Light.StrandedPause, d.Light.StrandedPauseMax = config.Duration(3*time.Minute), config.Duration(time.Hour)
	p := Params{Anchors: []config.Anchor{{URL: srv.URL}}, Light: d.Light, Freshness: d.Freshness}
	s, err := snapshotOf(&p, g, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s.Rounds = 1
	dir := filepath.Join(t.TempDir(), "ledger")
	root := follow.Trust{Height: 5}
	own := "5:" + hex.EncodeToString(root.Hash[:])
	if err := os.WriteFile(dir+".refused", []byte(own+":"+strconv.FormatInt(int64(time.Hour), 10)+":"+strconv.FormatUint(fold.Rules, 10)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(dir+".refused", set, set); err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	if _, err := s.Beside(context.Background(), dir, root, 0, nil, nil); err != nil || asked.Load() == 0 {
		t.Fatalf("a start after the term of a refusal asked for a snapshot %d times: %v", asked.Load(), err)
	}
	raw, err := os.ReadFile(dir + ".refused")
	if err != nil {
		t.Fatal(err)
	}
	field, ok := strings.CutPrefix(strings.TrimSuffix(string(raw), "\n"), own+":")
	field, ruled := strings.CutSuffix(field, ":"+strconv.FormatUint(fold.Rules, 10))
	n, perr := strconv.ParseInt(field, 10, 64)
	if !ok || !ruled || perr != nil || time.Duration(n) < 90*time.Second || time.Duration(n) > 3*time.Minute {
		t.Fatalf("the refusal written again before the attempt: %q", raw)
	}
	if info, err := os.Stat(dir + ".refused"); err != nil || info.ModTime().Before(before.Add(-time.Second)) {
		t.Fatalf("the refusal was not written again at the start: %v", err)
	}
}

func TestUnknownRulesBelowTheTrustedBlock(t *testing.T) {
	for _, strandable := range []bool{true, false} {
		t.Run(fmt.Sprintf("strandable %v", strandable), func(t *testing.T) {
			l := testLedger(t)
			p, err := follow.NewPinned(l, follow.Trust{Height: 2}, []follow.Through{noBlocks{}}, time.Now, time.Hour, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			d := config.Default()
			g, err := gate.New(gate.Config{ChainID: []byte(testGenesis().ChainID), Rule: d.Freshness.Rule(d.Light.TrustPeriod), Timeout: time.Second, Drift: time.Minute,
				SavePath: filepath.Join(t.TempDir(), freshFile)}, []gate.Entry{{Name: "a"}}, nil, func(uint64) ([]fresh.Signer, bool) { return nil, false }, clock.System{}, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			now := start
			c := &Chain{Live: &Live{Pinned: p, Gate: g}, strandable: strandable, strandedPause: 2 * time.Second, log: slog.New(slog.DiscardHandler), wall: func() time.Time { return now }}
			if err := c.checkStranded(); err != nil || !c.stopAt.IsZero() || c.NeedsUpdate() {
				t.Fatalf("a step before any evidence: %v, stop %v", err, c.stopAt)
			}
			c.noteUpgrade(fmt.Errorf("%w: %w", follow.ErrPending, follow.ErrUpgrade))
			err = c.checkStranded()
			if _, at := c.Stranding(); err != nil || !c.NeedsUpdate() || (at != 0) != strandable {
				t.Fatalf("a step after a pulse check met unknown rules: %v, needs an update %v, stop at %d", err, c.NeedsUpdate(), at)
			}
			now = start.Add(3 * time.Second)
			err = c.checkStranded()
			if strandable != errors.Is(err, follow.ErrStranded) || errors.Is(err, follow.ErrUpgrade) {
				t.Fatalf("a step after the pause: %v", err)
			}
		})
	}
}

func TestAnUpdateShowsOnlyWhilePending(t *testing.T) {
	for _, tc := range []struct {
		name   string
		ledger uint64
		root   int64
		shown  bool
	}{
		{"pending below the trusted block", 0, 2, true},
		{"trusted at the trusted block", 1, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := testLedger(t)
			for h := uint64(1); h <= tc.ledger; h++ {
				if err := l.Tick(h, testGenesis().Time+h); err != nil {
					t.Fatal(err)
				}
			}
			p, err := follow.NewPinned(l, follow.Trust{Height: tc.root}, []follow.Through{noBlocks{}}, time.Now, time.Hour, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			lv := &Live{Pinned: p}
			lv.noteUpgrade(fmt.Errorf("%w: %w", follow.ErrPending, follow.ErrUpgrade))
			if st, _ := p.Standing(); lv.NeedsUpdate() != tc.shown {
				t.Fatalf("standing %v: needs an update %v", st, lv.NeedsUpdate())
			}
		})
	}
}

func TestTheStopOfAStrandedNodeFollowsTheMonotonicClock(t *testing.T) {
	monotonic := func(at time.Time) bool { return strings.Contains(at.String(), " m=") }
	g := testGenesis()
	gb, err := genesis.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	gen := filepath.Join(dir, "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	d := config.Default()
	d.Light.TrustHeight, d.Light.TrustHash, d.Light.Snapshot = 2, hex.EncodeToString(make([]byte, 32)), false
	ch, err := Open(context.Background(), Params{Genesis: gen, Dir: filepath.Join(dir, "chain"), Anchors: []config.Anchor{{URL: "https://192.0.2.1:26660"}}, Light: d.Light, Freshness: d.Freshness}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if at := ch.wall(); !monotonic(at) {
		t.Fatalf("the default clock of a stop has no monotonic reading: %v", at)
	}
	p, err := follow.NewPinned(testLedger(t), follow.Trust{Height: 2}, []follow.Through{noBlocks{}}, time.Now, time.Hour, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	c := &Chain{Live: &Live{Pinned: p}, strandable: true, strandedPause: time.Hour, log: slog.New(slog.DiscardHandler), wall: time.Now}
	c.below.Store(true)
	if err := c.checkStranded(); err != nil || c.stopAt.IsZero() || !monotonic(c.stopAt) {
		t.Fatalf("a stop without a monotonic reading moves with the wall clock: %v %v", c.stopAt, err)
	}
}
