package chain

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"

	"github.com/crn4/writ/follow"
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
			c := &Chain{Live: &Live{Pinned: p}, strandable: true}
			c.below.Store(true)
			if got := c.stranded(); got != tc.stranded {
				t.Fatalf("stranded %v, want %v", got, tc.stranded)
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
	if err := c.checkStranded(); err != nil || !c.stopAt.IsZero() {
		t.Fatalf("a step that is no longer stranded: %v, stop %v", err, c.stopAt)
	}
	c.strandable = true
	now = start.Add(3 * time.Second)
	if err := c.checkStranded(); err != nil || c.stopAt.Before(now.Add(time.Second)) {
		t.Fatalf("a step stranded again: %v, stop %v", err, c.stopAt.Sub(now))
	}
}

func TestBesideAfterARefusalIsNotStrandable(t *testing.T) {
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
	if err := os.WriteFile(dir+".refused", []byte("5:"+hex.EncodeToString(root.Hash[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if replaced, busy, err := s.Beside(context.Background(), dir, root, 0, nil, nil); replaced || busy || err != nil || !strings.Contains(buf.String(), "an earlier start refused this trusted block") {
		t.Fatalf("a start beside the ledger after a refusal: %v %v %v\n%s", replaced, busy, err, buf.String())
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
	if err := os.WriteFile(dir+".tried", []byte("5:"+hex.EncodeToString(root.Hash[:])+":0:true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if replaced, busy, err := s.Beside(context.Background(), dir, root, 0, nil, nil); replaced || !busy || err != nil || !strings.Contains(buf.String(), "the last attempt to take a ledger from a snapshot did not finish") {
		t.Fatalf("a start beside the ledger after a crash: %v %v %v\n%s", replaced, busy, err, buf.String())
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
	if replaced, busy, err := s.Beside(context.Background(), dir, follow.Trust{Height: 5}, 0, nil, nil); replaced || !busy || err != nil {
		t.Fatalf("a start beside the ledger with a record it cannot read: %v %v %v", replaced, busy, err)
	}
}
