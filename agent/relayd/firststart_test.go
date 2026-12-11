package relayd

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
)

type recorded struct {
	mu    sync.Mutex
	lines []string
}

type recorder struct {
	r     *recorded
	attrs []slog.Attr
}

func (h recorder) Enabled(context.Context, slog.Level) bool { return true }
func (h recorder) WithAttrs(a []slog.Attr) slog.Handler {
	return recorder{r: h.r, attrs: append(append([]slog.Attr(nil), h.attrs...), a...)}
}
func (h recorder) WithGroup(string) slog.Handler { return h }
func (h recorder) Handle(_ context.Context, rec slog.Record) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%s msg=%q", rec.Level, rec.Message)
	rec.Attrs(func(a slog.Attr) bool { fmt.Fprintf(&b, " %s=%q", a.Key, a.Value.String()); return true })
	h.r.mu.Lock()
	h.r.lines = append(h.r.lines, b.String())
	h.r.mu.Unlock()
	return nil
}

func (r *recorded) beforeUp() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	before, _, _ := strings.Cut(strings.Join(r.lines, "\n"), `msg="tunnel up"`)
	return before
}

func firstStart(t *testing.T) (*anchortest.Cluster, config.Relay) {
	t.Helper()
	c := anchortest.New(t, anchorBin, 4)
	for i := range 4 {
		c.WaitHeight(i, 1)
	}
	gb, err := genesis.Marshal(&c.G)
	if err != nil {
		t.Fatal(err)
	}
	gen := filepath.Join(t.TempDir(), "genesis.json")
	if err := os.WriteFile(gen, gb, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultRelay()
	cfg.Dir, cfg.Genesis = t.TempDir(), gen
	for i := range 4 {
		cfg.Anchors = append(cfg.Anchors, config.Anchor{URL: c.URL(i)})
	}
	cfg.Light.TrustHeight, cfg.Light.TrustHash = 1, hex.EncodeToString(c.BlockHash(0, 1))
	cfg.Relay.Listen = "127.0.0.1:0"
	return c, cfg
}

func startRelay(t *testing.T, cfg config.Relay, rec *recorded) *Relay {
	t.Helper()
	r, err := Open(context.Background(), cfg, slog.New(recorder{r: rec}))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	within(t, 30*time.Second, "relay up", r.Up)
	return r
}

func TestFirstStartAtBlockOneClimbsOnlyAfterTheFirstRound(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c, cfg := firstStart(t)
	rec := &recorded{}
	r := startRelay(t, cfg, rec)
	if before := rec.beforeUp(); strings.Contains(before, `msg="follow"`) || strings.Contains(before, "snapshot") {
		t.Fatalf("a warning before the first round:\n%s", before)
	}
	k := anchortest.Key(t, "someone")
	h := uint64(c.Submit(0, c.Grant(&k, 1)))
	within(t, 10*time.Second, "a new block applied between rounds", func() bool { return r.d.Status().Height >= h })
}

func TestRebootClimbsOnlyAfterTheBootsFirstRound(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c, cfg := firstStart(t)
	cfg.Light.ClockDrift = config.Duration(13 * time.Second)
	cfg.Freshness.Lag, cfg.Freshness.Timeout, cfg.Freshness.Slack = config.Duration(8*time.Second), config.Duration(2*time.Second), config.Duration(12*time.Second)
	cfg.Freshness.Window = config.Duration(time.Hour)
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	first := &recorded{}
	ctx, cancel := context.WithCancel(context.Background())
	r, err := Open(context.Background(), cfg, slog.New(recorder{r: first}))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			cancel()
			<-done
		}
	})
	within(t, 30*time.Second, "relay up", r.Up)
	cancel()
	<-done
	stopped = true
	path := filepath.Join(cfg.Dir, "fresh")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := fresh.DecodeRuleState(b)
	if err != nil || !s.Grant.OK {
		t.Fatalf("no grant saved: %v", err)
	}
	other := fresh.BootID{0xee, 0xee}
	s.Boot, s.Ref.Boot, s.Grant.Base.Boot = other, other, other
	if err := os.WriteFile(path, s.Append(nil), 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(15 * time.Second)
	k := anchortest.Key(t, "someone")
	h := c.Submit(0, c.Grant(&k, 1))
	for i := range 4 {
		c.WaitHeight(i, h+1)
	}
	second := &recorded{}
	r2, err := Open(context.Background(), cfg, slog.New(recorder{r: second}))
	if err != nil {
		t.Fatal(err)
	}
	saved := r2.src.Height()
	if saved >= uint64(h) {
		t.Fatalf("the relay saved height %d before the block at %d was made", saved, h)
	}
	var seen atomic.Uint64
	r2.src.seen = func(at uint64) { seen.CompareAndSwap(0, at+1) }
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan error, 1)
	go func() { done2 <- r2.Run(ctx2) }()
	t.Cleanup(func() { cancel2(); <-done2 })
	within(t, 30*time.Second, "relay up", r2.Up)
	if at := seen.Load(); at != saved+1 {
		t.Fatalf("after a reboot the relay was at height %d when the boot's first round started, want the saved %d: it climbed before the round", at-1, saved)
	}
	if before := second.beforeUp(); strings.Contains(before, `msg="follow"`) {
		t.Fatalf("a follow warning after a reboot, before the boot's first round:\n%s", before)
	}
	within(t, 30*time.Second, "the climb after the first round", func() bool { return r2.d.Status().Height >= uint64(h) })
}
