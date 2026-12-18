package follow

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strconv"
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
	if _, err := b.Run(ctx); !errors.Is(err, ErrTried) || errors.Is(err, ErrSettled) || s.pieces != asked || !strings.HasSuffix(record(), ":2:false\n") {
		t.Fatalf("the start after the second crash: %v after %d more pieces, record %q", err, s.pieces-asked, record())
	}
	crash()
	if s.pieces <= asked || !strings.HasSuffix(record(), ":2:true\n") {
		t.Fatalf("the third attempt: %d more pieces, record %q", s.pieces-asked, record())
	}
}

func TestBesideCountsAFailedAttempt(t *testing.T) {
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
	if r, _ := os.ReadFile(b.marker()); !strings.HasSuffix(string(r), ":2:false\n") || b.Fails() != 2 {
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
			want := []byte(nil)
			if tc.crashes > 0 {
				want = []byte(strconv.FormatInt(b.Root.Height, 10) + ":" + hex.EncodeToString(b.Root.Hash[:]) + ":fails:" + strconv.Itoa(tc.crashes) + ":false\n")
			}
			if after, _ := os.ReadFile(b.marker()); !bytes.Equal(after, want) {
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

func TestBesideCountsACrashInTheDownload(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	for _, tc := range []struct {
		name     string
		beside   bool
		at       int
		building bool
	}{
		{"beside, a crash after the first piece", true, 2, true},
		{"beside, a crash before any byte", true, 1, false},
		{"a first start, a crash after the first piece", false, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &snapSource{source: &source{c: c}, file: c.snapshotAt(at, 0), height: uint64(at), piece: 256}
			s.change = func(n int, _ *Piece) error {
				if n == tc.at {
					panic("a download that crashes the client")
				}
				return nil
			}
			b, dir := c.boot(t, c.trust(c.top), s)
			b.Beside = tc.beside
			s.marker = b.marker()
			if tc.beside {
				c.below(t, dir, 3)
			}
			func() {
				defer func() {
					if recover() == nil {
						t.Fatal("the download did not crash")
					}
				}()
				b.Run(ctx)
			}()
			raw, err := os.ReadFile(b.marker())
			if building := err == nil && strings.HasSuffix(string(raw), ":0:true\n"); building != tc.building {
				t.Fatalf("the record after a crash in the download: %q %v", raw, err)
			}
			if !tc.beside {
				absent(t, b.marker())
				return
			}
			s.change = nil
			asked := s.pieces
			_, err = b.Run(ctx)
			if skipped := errors.Is(err, ErrTried) && s.pieces == asked && b.Fails() == 1; skipped != tc.building {
				t.Fatalf("the start after a crash in the download: %v after %d more pieces, %d failed attempts", err, s.pieces-asked, b.Fails())
			}
		})
	}
}

func triedRecord(root Trust, rest string) []byte {
	return []byte(strconv.FormatInt(root.Height, 10) + ":" + hex.EncodeToString(root.Hash[:]) + ":" + rest)
}

func TestTriedRecord(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	for _, tc := range []struct {
		name  string
		raw   []byte
		skip  bool
		after int
	}{
		{"failed attempts, none in progress", triedRecord(root, "fails:2:false\n"), false, 0},
		{"failed attempts and one in progress", triedRecord(root, "fails:1:true\n"), true, 2},
		{"an attempt in progress", triedRecord(root, "fails:0:true\n"), true, 1},
		{"at the most failed attempts, one in progress", triedRecord(root, "fails:1048576:true\n"), true, 1048576},
		{"the older layout, crashes and none in progress", triedRecord(root, "2:false\n"), false, 0},
		{"the older layout, an attempt in progress", triedRecord(root, "1:true\n"), true, 2},
		{"the older layout without a newline", triedRecord(root, "3:true"), true, 4},
		{"the empty record of a first start", []byte{}, false, 0},
		{"garbage", []byte("garbage\n"), false, 0},
		{"another tag", triedRecord(root, "crashes:1:true\n"), false, 0},
		{"six fields", triedRecord(root, "fails:1:1:true\n"), false, 0},
		{"not a number", triedRecord(root, "fails:abc:true\n"), false, 0},
		{"negative", triedRecord(root, "fails:-1:true\n"), false, 0},
		{"above the most failed attempts", triedRecord(root, "fails:1048577:true\n"), false, 0},
		{"an overflow", triedRecord(root, "fails:99999999999999999999:true\n"), false, 0},
		{"neither true nor false", triedRecord(root, "fails:1:maybe\n"), false, 0},
		{"two newlines", triedRecord(root, "fails:1:true\n\n"), false, 0},
		{"another trusted block", triedRecord(c.trust(c.top-1), "fails:1:true\n"), false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
			b, dir := c.boot(t, root, src)
			b.Beside = true
			src.marker = b.marker()
			c.below(t, dir, 3)
			if err := os.WriteFile(b.marker(), tc.raw, 0o600); err != nil {
				t.Fatal(err)
			}
			h, err := b.Run(ctx)
			if tc.skip {
				if !errors.Is(err, ErrTried) || errors.Is(err, ErrSettled) || src.pieces != 0 || b.Fails() != tc.after {
					t.Fatalf("a skip expected: %v, %d pieces, %d failed attempts", err, src.pieces, b.Fails())
				}
				raw, _ := os.ReadFile(b.marker())
				if want := triedRecord(root, "fails:"+strconv.Itoa(tc.after)+":false\n"); !bytes.Equal(raw, want) || len(strings.Split(string(raw), ":")) == 4 {
					t.Fatalf("the record after a skip %q, want %q", raw, want)
				}
				h, err = b.Run(ctx)
			}
			if err != nil || h != uint64(at) {
				t.Fatalf("the attempt: %d %v", h, err)
			}
			absent(t, b.marker())
		})
	}
}

func TestBesideMarkThatCannotBeWritten(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	c.quiet(2)
	s := &snapSource{source: &source{c: c}, file: c.snapshotAt(at, 0), height: uint64(at), piece: 256}
	b, dir := c.boot(t, c.trust(c.top), s)
	b.Beside = true
	s.marker = b.marker()
	c.below(t, dir, 3)
	s.change = func(n int, _ *Piece) error {
		if n == 1 {
			if err := os.MkdirAll(filepath.Join(b.marker(), "in-the-way"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}
	if _, err := b.Run(ctx); !errors.Is(err, ErrInstall) || errors.Is(err, ErrSettled) || s.pieces != 1 {
		t.Fatalf("a mark that cannot be written: %v after %d pieces", err, s.pieces)
	}
	if l := opened(t, dir); l.Height() != 3 {
		t.Fatalf("the ledger moved to %d", l.Height())
	}
}

func TestBesideAnswerWithoutAByteIsNoMark(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	calls := 0
	change := func(int, *Piece) error {
		calls++
		if calls > 1 {
			panic("a download that crashes the client")
		}
		return errors.New("a connection cut before any byte")
	}
	a := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 256, change: change}
	z := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 256, change: change}
	b, dir := c.boot(t, c.trust(c.top), a, z)
	b.Beside = true
	a.marker, z.marker = b.marker(), b.marker()
	c.below(t, dir, 3)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the download did not crash")
			}
		}()
		b.Run(ctx)
	}()
	if raw, err := os.ReadFile(b.marker()); err == nil && strings.HasSuffix(string(raw), ":true\n") {
		t.Fatalf("an answer without a byte marked the attempt: %q", raw)
	}
}
