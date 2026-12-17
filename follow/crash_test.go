package follow

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type slowBuild struct {
	*snapSource
	delay   time.Duration
	delayed bool
}

func (s *slowBuild) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	if off == 0 {
		s.delayed = false
	}
	return s.snapSource.Piece(ctx, below, height, off)
}

func (s *slowBuild) Through(ctx context.Context, from, to int64) (Page, error) {
	if _, err := os.Lstat(s.marker); err == nil && !s.delayed {
		s.delayed = true
		select {
		case <-time.After(s.delay):
		case <-ctx.Done():
			return Page{}, ctx.Err()
		}
	}
	return s.snapSource.Through(ctx, from, to)
}

type hangSnap struct{ *snapSource }

func (h *hangSnap) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	h.pieces++
	<-ctx.Done()
	return Piece{}, ctx.Err()
}

func TestBesideRoundTime(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	t.Run("a round that runs out after the download", func(t *testing.T) {
		src := &slowBuild{snapSource: &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}, delay: 450 * time.Millisecond}
		b, dir := c.boot(t, root, src)
		b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 3, 300*time.Millisecond, time.Millisecond, 2*time.Millisecond
		src.marker = b.marker()
		c.below(t, dir, 3)
		rounds := 1
		b.Failed = func(int, error) { rounds++ }
		if h, err := b.Run(ctx); err != nil || h != uint64(at) || rounds != 2 {
			t.Fatalf("%d rounds: %d %v", rounds, h, err)
		}
		c.same(t, opened(t, dir))
	})
	t.Run("a round that runs out before the download", func(t *testing.T) {
		src := &hangSnap{&snapSource{source: &source{c: c}}}
		b, dir := c.boot(t, root, src)
		b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 3, 50*time.Millisecond, time.Millisecond, 2*time.Millisecond
		src.marker = b.marker()
		c.below(t, dir, 3)
		rounds := 1
		b.Failed = func(int, error) { rounds++ }
		if _, err := b.Run(ctx); !errors.Is(err, ErrBusy) || errors.Is(err, ErrSettled) || rounds != 3 || src.pieces != 3 {
			t.Fatalf("%d rounds, %d requests: %v", rounds, src.pieces, err)
		}
	})
	t.Run("a snapshot that does not check while the other anchor hangs", func(t *testing.T) {
		for range 16 {
			bad := &snapSource{source: &source{c: c}, file: honest, height: uint64(at - 1), piece: 1 << 20}
			hang := &hangSnap{&snapSource{source: &source{c: c}}}
			b, dir := c.boot(t, root, bad, hang)
			b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 3, 100*time.Millisecond, time.Millisecond, 2*time.Millisecond
			bad.marker, hang.marker = b.marker(), b.marker()
			c.below(t, dir, 3)
			if _, err := b.Run(ctx); err == nil || errors.Is(err, ErrSettled) || bad.pieces > 1 {
				t.Fatalf("the snapshot that does not check was downloaded %d times: %v", bad.pieces, err)
			}
		}
	})
	t.Run("a snapshot that does not check and a good one", func(t *testing.T) {
		for range 16 {
			bad := &snapSource{source: &source{c: c}, file: honest, height: uint64(at - 1), piece: 1 << 20}
			good := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
			b, dir := c.boot(t, root, bad, good)
			b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 3, time.Second, time.Millisecond, 2*time.Millisecond
			bad.marker, good.marker = b.marker(), b.marker()
			c.below(t, dir, 3)
			rounds := 1
			b.Failed = func(int, error) { rounds++ }
			if h, err := b.Run(ctx); err != nil || h != uint64(at) || rounds != 1 {
				t.Fatalf("%d rounds: %d %v", rounds, h, err)
			}
		}
	})
}

func TestBesideCrashGuard(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	s := &snapSource{source: &source{c: c}, file: c.snapshotAt(at, 0), height: uint64(at), piece: 1 << 20, panics: true}
	b, dir := c.boot(t, c.trust(c.top), s)
	b.Beside = true
	s.marker = b.marker()
	c.below(t, dir, 3)
	crash := func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the build did not crash")
			}
		}()
		b.Run(ctx)
	}
	record := func() string {
		r, _ := os.ReadFile(b.marker())
		return string(r)
	}
	crash()
	if !strings.HasSuffix(record(), ":0:true\n") {
		t.Fatalf("the record after the first crash: %q", record())
	}
	asked := s.pieces
	if _, err := b.Run(ctx); !errors.Is(err, ErrTried) || errors.Is(err, ErrSettled) || s.pieces != asked || !strings.HasSuffix(record(), ":1:false\n") {
		t.Fatalf("the start after the first crash: %v after %d more pieces, record %q", err, s.pieces-asked, record())
	}
	crash()
	if s.pieces <= asked || !strings.HasSuffix(record(), ":1:true\n") {
		t.Fatalf("the second attempt: %d more pieces, record %q", s.pieces-asked, record())
	}
	asked = s.pieces
	if _, err := b.Run(ctx); !errors.Is(err, ErrTriedAgain) || !errors.Is(err, ErrSettled) || s.pieces != asked {
		t.Fatalf("the start after the second crash: %v after %d more pieces", err, s.pieces-asked)
	}
}

func TestBesideKeepsTheCrashCountAfterAFailure(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	bad := &snapSource{source: &source{c: c}, file: honest, height: uint64(at - 1), piece: 1 << 20}
	b, dir := c.boot(t, c.trust(c.top), bad)
	b.Beside = true
	bad.marker = b.marker()
	c.below(t, dir, 3)
	if err := b.mark(1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Run(ctx); err == nil || bad.pieces == 0 {
		t.Fatalf("an attempt with a snapshot that does not check: %v after %d pieces", err, bad.pieces)
	}
	if r, _ := os.ReadFile(b.marker()); !strings.HasSuffix(string(r), ":1:false\n") {
		t.Fatalf("the record after an ordinary failure: %q", r)
	}
}

func TestFirstStartIgnoresABesideRecord(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	b, dir := c.boot(t, c.trust(c.top), src)
	src.marker = b.marker()
	if err := b.mark(1, false); err != nil {
		t.Fatal(err)
	}
	if h, err := b.Run(ctx); err != nil || h != uint64(at) {
		t.Fatalf("a first start with a record of a start beside a ledger: %d %v", h, err)
	}
	absent(t, b.marker())
	c.same(t, opened(t, dir))
}

func TestFirstStartTakesABesideCrashForACrash(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	b, _ := c.boot(t, c.trust(c.top), src)
	src.marker = b.marker()
	if err := b.mark(0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Run(ctx); !errors.Is(err, ErrTried) || src.pieces != 0 {
		t.Fatalf("a first start after a crash beside a ledger: %v after %d pieces", err, src.pieces)
	}
	absent(t, b.marker())
}

func TestBesideDoesNotAskAgainAnAnchorWithoutASnapshot(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	large := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	down := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20, err: errDown}
	b, dir := c.boot(t, c.trust(c.top), large, down)
	b.Beside, b.Rounds, b.Round, b.Pause, b.Longest, b.Max = true, 4, time.Second, time.Millisecond, 2*time.Millisecond, uint64(len(honest)-1)
	large.marker, down.marker = b.marker(), b.marker()
	c.below(t, dir, 3)
	rounds := 1
	b.Failed = func(int, error) { rounds++ }
	if _, err := b.Run(ctx); !errors.Is(err, ErrBusy) || rounds != 4 || large.pieces != 1 || down.pieces != 4 {
		t.Fatalf("%d rounds, the anchor with a snapshot too large asked %d times, the silent one %d: %v", rounds, large.pieces, down.pieces, err)
	}
}

func TestAStopInThePauseBetweenRoundsIsNoCrash(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	for _, tc := range []struct {
		name    string
		beside  bool
		crashes int
	}{
		{"a first start", false, 0},
		{"beside, no crash before", true, 0},
		{"beside, one crash before", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20, pageErr: errors.New("snapstart: blocks: 429 Too Many Requests")}
			b, dir := c.boot(t, c.trust(c.top), src)
			b.Beside, b.Pause, b.Longest = tc.beside, time.Hour, time.Hour
			src.marker = b.marker()
			if tc.beside {
				b.Rounds = 4
				c.below(t, dir, 3)
				if tc.crashes > 0 {
					if err := b.mark(tc.crashes, false); err != nil {
						t.Fatal(err)
					}
				}
			}
			stop, cancel := context.WithCancel(ctx)
			defer cancel()
			var record []byte
			paused := false
			b.Failed = func(int, error) {
				paused = true
				record, _ = os.ReadFile(b.marker())
				cancel()
			}
			if _, err := b.Run(stop); !paused || src.pieces == 0 || err == nil {
				t.Fatalf("no pause after a download: %v", err)
			}
			if after, _ := os.ReadFile(b.marker()); (after == nil) != (record == nil) || !bytes.Equal(after, record) {
				t.Fatalf("the record after a stop in the pause %q, in the pause %q", after, record)
			}
			src.pageErr, b.Failed, b.Pause = nil, nil, 0
			asked := src.pieces
			if h, err := b.Run(ctx); err != nil || h != uint64(at) || src.pieces == asked {
				t.Fatalf("the start after a stop in the pause, record %q: %d %v", record, h, err)
			}
			c.same(t, opened(t, dir))
		})
	}
}
