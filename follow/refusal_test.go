package follow

import (
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func refusalTerm(t *testing.T, b *Boot) (time.Duration, time.Time) {
	t.Helper()
	raw, err := os.ReadFile(b.refusal())
	if err != nil {
		t.Fatal(err)
	}
	own := trustRecord(b.Root)
	rest, ok := strings.CutPrefix(string(raw), string(own[:len(own)-1])+":")
	if !ok {
		t.Fatalf("a refusal of another trusted block: %q", raw)
	}
	n, err := strconv.ParseInt(strings.TrimSuffix(rest, "\n"), 10, 64)
	if err != nil {
		t.Fatalf("the term of a refusal: %q", raw)
	}
	info, err := os.Stat(b.refusal())
	if err != nil {
		t.Fatal(err)
	}
	return time.Duration(n), info.ModTime()
}

func TestBesideRefusalHoldsForItsTerm(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	foreign := root
	foreign.Hash[0] ^= 1
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	b, dir := c.boot(t, foreign, src)
	b.Beside = true
	src.marker = b.marker()
	c.below(t, dir, 3)
	now := c.now()
	b.Now = func() time.Time { return now }
	b.Term = func(fails int) time.Duration { return time.Duration(fails) * time.Hour }
	run := func(want error, download bool, fails int) {
		t.Helper()
		asked := src.pieces
		_, err := b.Run(ctx)
		if !errors.Is(err, want) || errors.Is(err, ErrSettled) || (src.pieces > asked) != download || b.Fails() != fails {
			t.Fatalf("at %v: %v after %d pieces, %d failed attempts", now.Sub(c.now()), err, src.pieces-asked, b.Fails())
		}
	}

	run(ErrRoot, true, 1)
	term, set := refusalTerm(t, b)
	if term < 30*time.Minute || term > time.Hour || !set.Equal(now) {
		t.Fatalf("the first refusal: term %v, set at %v", term, set.Sub(c.now()))
	}
	now = now.Add(term - time.Second)
	run(ErrRefused, false, 1)

	now = now.Add(time.Second)
	src.change = func(n int, _ *Piece) error {
		if _, at := refusalTerm(t, b); n == 1 && !at.Equal(now) {
			t.Fatalf("the refusal was not written again before the download: set at %v", at.Sub(c.now()))
		}
		return nil
	}
	run(ErrRoot, true, 2)
	src.change = nil
	if term, set = refusalTerm(t, b); term < time.Hour || term > 2*time.Hour || !set.Equal(now) {
		t.Fatalf("the second refusal: term %v, set at %v", term, set.Sub(c.now()))
	}
	now = now.Add(time.Hour - time.Second)
	run(ErrRefused, false, 2)

	now = set.Add(-time.Minute)
	run(ErrRoot, true, 3)

	b.Root = root
	if h, err := b.Run(ctx); err != nil || h != uint64(at) {
		t.Fatalf("another trusted block during the term: %d %v", h, err)
	}
	absent(t, b.refusal(), b.marker())
	c.same(t, opened(t, dir))
}

func TestBesideRefusalEndsWithTheTrustedBlockTaken(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	for _, tc := range []struct {
		name  string
		since time.Duration
		term  time.Duration
		taken bool
	}{
		{"within its term", -time.Minute, time.Hour, false},
		{"after its term", -2 * time.Hour, time.Hour, true},
		{"written in the future", time.Hour, time.Hour, true},
		{"from an older release", -time.Minute, -1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
			b, dir := c.boot(t, root, src)
			b.Beside = true
			b.Term = func(int) time.Duration { return time.Hour }
			src.marker = b.marker()
			c.below(t, dir, 3)
			own := trustRecord(root)
			record := string(own)
			if tc.term >= 0 {
				record = string(own[:len(own)-1]) + ":" + strconv.FormatInt(int64(tc.term), 10) + "\n"
			}
			if err := os.WriteFile(b.refusal(), []byte(record), 0o600); err != nil {
				t.Fatal(err)
			}
			set := c.now().Add(tc.since)
			if err := os.Chtimes(b.refusal(), set, set); err != nil {
				t.Fatal(err)
			}
			h, err := b.Run(ctx)
			if !tc.taken {
				if !errors.Is(err, ErrRefused) || src.pieces != 0 {
					t.Fatalf("%v after %d pieces", err, src.pieces)
				}
				return
			}
			if err != nil || h != uint64(at) {
				t.Fatalf("%d %v", h, err)
			}
			absent(t, b.refusal(), b.marker())
			c.same(t, opened(t, dir))
		})
	}
}

func TestBesideRefusalTermIsSpread(t *testing.T) {
	c := busyChain(t)
	b, _ := c.boot(t, c.trust(c.top))
	b.Beside = true
	const p = time.Hour
	b.Term = func(int) time.Duration { return p }
	seen := map[time.Duration]bool{}
	for range 64 {
		if err := b.refuse(); err != nil {
			t.Fatal(err)
		}
		term, _ := refusalTerm(t, b)
		if term < p/2 || term > p {
			t.Fatalf("a term of %v outside [%v, %v]", term, p/2, p)
		}
		seen[term] = true
	}
	if len(seen) < 32 {
		t.Fatalf("%d different terms of 64", len(seen))
	}
}

func TestBesideKilledInTheDownloadAfterARefusalDownloadsOncePerTerm(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	foreign := c.trust(c.top)
	foreign.Hash[0] ^= 1
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 256}
	now := c.now()
	dir := ""
	start := func() *Boot {
		b, d := c.boot(t, foreign, src)
		if dir == "" {
			dir = d
		}
		b.Dir = dir
		b.Beside = true
		b.Now = func() time.Time { return now }
		b.Term = func(int) time.Duration { return time.Hour }
		src.marker = b.marker()
		return b
	}
	b := start()
	c.below(t, b.Dir, 3)
	downloads := 0
	src.change = func(n int, _ *Piece) error {
		if n == 1 {
			downloads++
		}
		return nil
	}
	if _, err := b.Run(ctx); !errors.Is(err, ErrRoot) || downloads != 1 {
		t.Fatalf("the first attempt: %v, %d downloads", err, downloads)
	}
	term, set := refusalTerm(t, b)
	now = set.Add(term)
	first := src.pieces
	src.change = func(n int, _ *Piece) error {
		if n == first+1 {
			downloads++
		}
		if n == first+2 {
			panic("a client killed in the download")
		}
		return nil
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the download was not killed")
			}
		}()
		start().Run(ctx)
	}()
	if downloads != 2 {
		t.Fatalf("%d downloads before the kill", downloads)
	}
	killed := now
	for i := range 20 {
		now = killed.Add(time.Duration(i) * 30 * time.Minute / 20)
		b := start()
		if _, err := b.Run(ctx); !errors.Is(err, ErrRefused) {
			t.Fatalf("a start %d after the kill: %v", i, err)
		}
	}
	if downloads != 2 {
		t.Fatalf("%d downloads within the term after the kill", downloads)
	}
}

func TestARefusalIsDroppedForAnotherTrustedBlockAndOnAFirstStart(t *testing.T) {
	c := busyChain(t)
	root := c.trust(c.top)
	other := c.trust(c.top - 1)
	for _, tc := range []struct {
		name   string
		beside bool
		of     Trust
	}{
		{"beside, a refusal of another trusted block", true, other},
		{"a first start, a refusal of this trusted block", false, root},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &snapSource{source: &source{c: c}}
			b, dir := c.boot(t, root, src)
			b.Beside = tc.beside
			b.Term = func(int) time.Duration { return time.Hour }
			src.marker = b.marker()
			if tc.beside {
				c.below(t, dir, 3)
			}
			own := trustRecord(tc.of)
			if err := os.WriteFile(b.refusal(), []byte(string(own[:len(own)-1])+":"+strconv.FormatInt(int64(time.Hour), 10)+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			now := c.now()
			if err := os.Chtimes(b.refusal(), now, now); err != nil {
				t.Fatal(err)
			}
			if _, err := b.Run(ctx); err == nil || errors.Is(err, ErrRefused) || src.pieces == 0 {
				t.Fatalf("%v after %d pieces", err, src.pieces)
			}
			absent(t, b.refusal())
		})
	}
}

func TestBesideWithoutATermTakesNothing(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	b, dir := c.boot(t, root, src)
	b.Beside, b.Term = true, nil
	src.marker = b.marker()
	c.below(t, dir, 3)
	own := trustRecord(root)
	record := []byte(string(own[:len(own)-1]) + ":" + strconv.FormatInt(int64(time.Hour), 10) + "\n")
	if err := os.WriteFile(b.refusal(), record, 0o600); err != nil {
		t.Fatal(err)
	}
	set := c.now().Add(-2 * time.Hour)
	if err := os.Chtimes(b.refusal(), set, set); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Run(ctx); !errors.Is(err, ErrNoTerm) || src.pieces != 0 {
		t.Fatalf("a start beside the ledger without a term: %v after %d pieces", err, src.pieces)
	}
	if term, at := refusalTerm(t, b); term != time.Hour || !at.Equal(set) {
		t.Fatalf("the refusal became %v written at %v", term, at)
	}
	absent(t, b.marker())
	if l := opened(t, dir); l.Height() != 3 {
		t.Fatalf("the ledger is at %d", l.Height())
	}
}
