package follow

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/cometbft/cometbft/light"
	lighthttp "github.com/cometbft/cometbft/light/provider/http"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

const trust = 30 * 24 * time.Hour

func run(t *testing.T, f *Follower) error {
	t.Helper()
	failed := 0
	for range 1000 {
		ok, err := f.Step(ctx)
		switch {
		case Fatal(err):
			return err
		case err != nil && !ok:
			if failed++; failed > 4 {
				return err
			}
		case err == nil && !ok:
			return nil
		default:
			failed = 0
		}
	}
	t.Fatal("the follower never settles")
	return nil
}

func (c *testChain) now() time.Time { return time.Unix(int64(c.ref.Time()), 0) }

func (c *testChain) follower(l *ledger.Ledger, sources ...Source) *Follower {
	f := New(l, c, sources, c.now, trust)
	f.next = 0
	return f
}

func (c *testChain) same(t *testing.T, l *ledger.Ledger) {
	t.Helper()
	if l.Height() != uint64(c.top) || l.Time() != uint64(c.headers[c.top].Time.Unix()) || l.State().AppHash() != c.ref.State().AppHash() {
		t.Fatalf("ledger at %d (time %d), chain at %d (time %d), same state %v", l.Height(), l.Time(), c.top,
			c.headers[c.top].Time.Unix(), l.State().AppHash() == c.ref.State().AppHash())
	}
}

func busyChain(t testing.TB) *testChain {
	c := newTestChain(t, 7)
	c.next(c.grant())
	c.quiet(5)
	c.next(c.grant())
	c.quiet(3)
	c.next(c.anchorSet("a"))
	c.next(c.anchorSet("b"))
	c.next(c.grant())
	c.next(c.grant())
	c.quiet(4)
	c.next(c.anchorSet("", "h"))
	c.next(c.grant())
	c.quiet(10)
	return c
}

func TestFollowsSparseBlocks(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	s := &source{c: c}
	if err := run(t, c.follower(l, s)); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	if s.calls != 1 {
		t.Fatalf("%d requests for one page", s.calls)
	}
	if in, ok := l.Included(op.KeyID{}, 1); !ok || in.Height != 1 || in.Time != start {
		t.Fatalf("the first operation: %+v %v", in, ok)
	}
}

func TestQuietChainTicks(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.quiet(100)
	l := c.ledger()
	s := &source{c: c}
	f := c.follower(l, s)
	if err := run(t, f); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	calls := s.calls
	c.quiet(50)
	if ok, err := f.Step(ctx); !ok || err != nil {
		t.Fatalf("a quiet stretch: %v %v", ok, err)
	}
	c.same(t, l)
	if s.calls != calls {
		t.Fatal("a quiet stretch asked for blocks")
	}
	if ok, err := f.Step(ctx); ok || err != nil {
		t.Fatalf("at the head: %v %v", ok, err)
	}
}

func TestNonEmptyHead(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.quiet(3)
	c.next(c.grant())
	l := c.ledger()
	withhold := func(p *cmtPage) { p.Blocks = p.Blocks[:len(p.Blocks)-1] }
	if err := run(t, c.follower(l, &source{c: c, edit: withhold})); !errors.Is(err, ErrDiverged) || l.Height() != 1 {
		t.Fatalf("the head's block withheld: %v at %d", err, l.Height())
	}
	f := c.follower(l, &source{c: c})
	if err := f.Settle(c.head(c.top)); err != nil || l.Height() != 1 {
		t.Fatalf("a head with transactions settled: %v at %d", err, l.Height())
	}
	if err := run(t, f); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
}

func TestFollowsInPages(t *testing.T) {
	c := newTestChain(t, 4)
	for range 7 {
		c.next(c.grant())
		c.quiet(2)
	}
	l := c.ledger()
	s := &source{c: c, max: 2}
	if err := run(t, c.follower(l, s)); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	if s.calls != 4 {
		t.Fatalf("%d pages of two for seven blocks", s.calls)
	}
}

func TestLaggingHeadIsIgnored(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	f := c.follower(l, &source{c: c})
	if err := run(t, f); err != nil {
		t.Fatal(err)
	}
	c.top -= 3
	if ok, err := f.Step(ctx); ok || err != nil || l.Height() != uint64(c.top+3) {
		t.Fatalf("a head below the ledger: %v %v at %d", ok, err, l.Height())
	}
}

func opBlocks(c *testChain) []int64 {
	var out []int64
	for h := int64(1); h <= c.top; h++ {
		if len(c.txs[h]) > 0 {
			out = append(out, h)
		}
	}
	return out
}

func TestRefusesBadBlocks(t *testing.T) {
	c := busyChain(t)
	ops := opBlocks(c)
	foreign := newTestChain(t, 4)
	for range ops[2] {
		foreign.next()
	}
	below := func(p *cmtPage) {
		if p.Blocks[0].Header.Height == ops[2] {
			h := ops[1]
			p.Blocks = append([]cmtDelivered{{Header: c.headers[h], Commit: c.commits[h], Txs: c.txs[h]}}, p.Blocks...)
		}
	}
	for _, tc := range []struct {
		name string
		max  int
		edit func(*cmtPage)
	}{
		{"transactions swapped", 0, func(p *cmtPage) { p.Blocks[1].Txs = p.Blocks[2].Txs }},
		{"a transaction dropped", 0, func(p *cmtPage) { p.Blocks[1].Txs = nil }},
		{"time moved", 0, func(p *cmtPage) { p.Blocks[1].Header.Time = p.Blocks[1].Header.Time.Add(time.Second) }},
		{"the commit of another block", 0, func(p *cmtPage) { p.Blocks[1].Commit = p.Blocks[2].Commit }},
		{"signed by another chain's anchors", 0, func(p *cmtPage) {
			p.Blocks[2].Commit = foreign.sign(&p.Blocks[2].Header, set(foreign.after[0]))
		}},
		{"a header naming another anchor set", 0, func(p *cmtPage) {
			b := &p.Blocks[2]
			b.Header.ValidatorsHash = set(foreign.after[0]).Hash()
			b.Commit = c.sign(&b.Header, set(c.after[b.Header.Height-2]))
		}},
		{"a header naming another next set", 0, func(p *cmtPage) {
			b := &p.Blocks[2]
			b.Header.NextValidatorsHash = set(foreign.after[0]).Hash()
			b.Commit = c.sign(&b.Header, set(c.after[b.Header.Height-2]))
		}},
		{"another chain id", 0, func(p *cmtPage) {
			b := &p.Blocks[1]
			b.Header.ChainID = "writ-other"
			b.Commit = c.sign(&b.Header, set(c.after[b.Header.Height-2]))
		}},
		{"a block below the asked range", 2, below},
		{"a block above the page", 0, func(p *cmtPage) { p.Last = p.Blocks[1].Header.Height - 1 }},
		{"the page beyond the head", 0, func(p *cmtPage) { p.Last = c.top + 1 }},
		{"an empty page short of the head", 0, func(p *cmtPage) { p.Blocks, p.Last = nil, ops[0] }},
		{"another head block", 0, func(p *cmtPage) {
			b := &p.Blocks[len(p.Blocks)-1]
			top := &c.headers[c.top]
			b.Header.Height, b.Header.Time, b.Header.ValidatorsHash, b.Header.NextValidatorsHash = c.top, top.Time, top.ValidatorsHash, top.NextValidatorsHash
			b.Commit = c.sign(&b.Header, set(c.after[c.top-2]))
		}},
		{"time before the ledger", 0, func(p *cmtPage) {
			b := &p.Blocks[1]
			b.Header.Time = p.Blocks[0].Header.Time
			b.Commit = c.sign(&b.Header, set(c.after[b.Header.Height-2]))
		}},
		{"time before the ledger's", 0, func(p *cmtPage) {
			b := &p.Blocks[1]
			b.Header.Time = p.Blocks[0].Header.Time.Add(-time.Second)
			b.Commit = c.sign(&b.Header, set(c.after[b.Header.Height-2]))
		}},
		{"the first block's time before the ledger's", 0, func(p *cmtPage) {
			b := &p.Blocks[0]
			b.Header.Time = time.Unix(start-1, 0).UTC()
			b.Commit = c.sign(&b.Header, set(c.after[max(b.Header.Height-2, 0)]))
		}},
		{"time past the head", 0, func(p *cmtPage) {
			b := &p.Blocks[1]
			b.Header.Time = c.headers[c.top].Time.Add(time.Second)
			b.Commit = c.sign(&b.Header, set(c.after[b.Header.Height-2]))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := c.ledger()
			bad := &source{c: c, edit: tc.edit, max: tc.max}
			f := c.follower(l, bad)
			ok, err := f.Step(ctx)
			for i := 0; ok && err == nil && i < 8; i++ {
				ok, err = f.Step(ctx)
			}
			if Fatal(err) || err == nil || l.Height() >= uint64(c.top) {
				t.Fatalf("a lying source alone: %v %v at %d", ok, err, l.Height())
			}
			if err := run(t, c.follower(l, bad, &source{c: c})); err != nil {
				t.Fatalf("with an honest source: %v", err)
			}
			c.same(t, l)
		})
	}
}

func TestUnsignedStateIsNotWithholding(t *testing.T) {
	c := busyChain(t)
	edit := func(p *cmtPage) {
		b := &p.Blocks[1]
		b.Header.AppHash = bytes.Repeat([]byte{7}, 32)
		b.Commit = cloneCommit(b.Commit)
		b.Commit.BlockID.Hash = b.Header.Hash()
	}
	_, err := c.follower(c.ledger(), &source{c: c, edit: edit}).Step(ctx)
	if !errors.Is(err, ErrSource) || !errors.Is(err, block.ErrSignature) || errors.Is(err, ErrWithheld) {
		t.Fatalf("a header its commit does not sign, with another state: %v", err)
	}
}

func TestAppliedBlocksAreRefused(t *testing.T) {
	c := busyChain(t)
	ops := opBlocks(c)
	top := c.top
	for _, at := range []int64{ops[1], top - 1} {
		again := ops[1]
		if at == top-1 {
			again = at
		}
		c.top = at
		l := c.ledger()
		if err := run(t, c.follower(l, &source{c: c})); err != nil || l.Height() != uint64(at) {
			t.Fatalf("up to %d: %v at %d", at, err, l.Height())
		}
		c.top = top
		edit := func(p *cmtPage) {
			p.Blocks = append([]cmtDelivered{{Header: c.headers[again], Commit: c.commits[again], Txs: c.txs[again]}}, p.Blocks...)
		}
		f := c.follower(l)
		n, err := f.page(ctx, &source{c: c, edit: edit}, l, c.head(top))
		if n != 0 || !errors.Is(err, ErrSource) || Fatal(err) || errors.Is(err, ErrWithheld) || l.Height() != uint64(at) {
			t.Fatalf("block %d again at %d: %v at %d", again, at, err, l.Height())
		}
	}
}

func TestBlocksWithinOneSecond(t *testing.T) {
	c := newTestChain(t, 7)
	c.next(c.grant())
	c.nextIn(300*time.Millisecond, c.grant())
	c.nextIn(300*time.Millisecond, c.grant())
	c.nextIn(300*time.Millisecond, c.grant())
	c.nextIn(300 * time.Millisecond)
	if c.headers[2].Time.Unix() != c.headers[3].Time.Unix() {
		t.Fatal("the test chain must have two blocks with transactions in one second")
	}
	l := c.ledger()
	if ok, err := c.follower(l, &source{c: c}).Step(ctx); !ok || err != nil {
		t.Fatalf("one page: %v %v", ok, err)
	}
	c.same(t, l)
}

func TestWithheldBlocks(t *testing.T) {
	c := busyChain(t)
	ops := opBlocks(c)
	for _, at := range []int64{ops[0], ops[2], ops[len(ops)-1]} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			withhold := func(p *cmtPage) {
				p.Blocks = slices.DeleteFunc(p.Blocks, func(d cmtDelivered) bool { return d.Header.Height == at })
			}
			l := c.ledger()
			if slices.Equal(c.after[at], c.after[at-1]) {
				if err := run(t, c.follower(l, &source{c: c, edit: withhold})); !errors.Is(err, ErrDiverged) || l.Height() >= uint64(at) {
					t.Fatalf("withheld by the only source: %v at %d", err, l.Height())
				}
			} else {
				err := run(t, c.follower(l, &source{c: c, edit: withhold}))
				if !errors.Is(err, ErrBlock) || Fatal(err) || l.Height() >= uint64(at) {
					t.Fatalf("an anchor set change withheld by the only source: %v at %d", err, l.Height())
				}
				if err := run(t, c.follower(l, &source{c: c, edit: withhold}, &source{c: c})); err != nil {
					t.Fatal(err)
				}
				c.same(t, l)
				return
			}
			l = c.ledger()
			f := c.follower(l, &source{c: c, edit: withhold}, &source{c: c, edit: withhold}, &source{c: c, err: errors.New("down")})
			for range 6 {
				if _, err := f.Step(ctx); Fatal(err) {
					t.Fatalf("an unreachable source counted as agreeing: %v", err)
				}
			}
			f = c.follower(l, &source{c: c, edit: withhold}, &source{c: c, edit: withhold})
			if _, err := f.Step(ctx); !errors.Is(err, ErrDiverged) {
				t.Fatalf("withheld by both: %v", err)
			}
			f = c.follower(l, &source{c: c, edit: withhold}, &source{c: c, err: errors.New("down")})
			if _, err := f.Step(ctx); !errors.Is(err, ErrBlock) || Fatal(err) {
				t.Fatalf("withheld by one, the other down: %v", err)
			}
			if _, err := f.Step(ctx); Fatal(err) {
				t.Fatalf("withheld by one, the other down, again: %v", err)
			}
			if err := run(t, c.follower(l, &source{c: c, edit: withhold}, &source{c: c})); err != nil {
				t.Fatal(err)
			}
			c.same(t, l)
		})
	}
}

func TestKeepsBlocksBeforeABadOne(t *testing.T) {
	c := busyChain(t)
	ops := opBlocks(c)
	l := c.ledger()
	bad := &source{c: c, edit: func(p *cmtPage) {
		if len(p.Blocks) > 2 {
			p.Blocks[2].Txs = nil
		}
	}}
	ok, err := c.follower(l, bad).Step(ctx)
	if !ok || !errors.Is(err, ErrSource) || l.Height() != uint64(ops[1]) {
		t.Fatalf("a bad third block: %v %v at %d", ok, err, l.Height())
	}
	if err := run(t, c.follower(l, &source{c: c})); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
}

func TestUnreachableSourcesRotate(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	down := &source{c: c, err: errors.New("down")}
	if ok, err := c.follower(l, down).Step(ctx); ok || !errors.Is(err, ErrBlock) || Fatal(err) {
		t.Fatalf("the only source down: %v %v", ok, err)
	}
	good := &source{c: c}
	if err := run(t, c.follower(l, down, good)); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
}

type stuck struct{}

func (stuck) Blocks(ctx context.Context, _, _ int64) (Page, error) {
	<-ctx.Done()
	return Page{}, ctx.Err()
}

func TestStepTimeoutIsNotAMissingBlock(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	sctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if ok, err := c.follower(l, stuck{}, stuck{}).Step(sctx); ok || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrBlock) || Fatal(err) {
		t.Fatalf("a step that ran out of time: %v %v", ok, err)
	}
}

func TestSettle(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.quiet(2)
	l := c.ledger()
	if err := run(t, c.follower(l, &source{c: c})); err != nil {
		t.Fatal(err)
	}
	f := c.follower(l)
	c.quiet(3)
	if err := f.Settle(c.head(c.top)); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	if err := f.Settle(c.head(c.top - 1)); err != nil || l.Height() != uint64(c.top) {
		t.Fatalf("an older header: %v at %d", err, l.Height())
	}
	at := l.Height()
	c.next(c.grant())
	c.quiet(2)
	if err := f.Settle(c.head(c.top)); err != nil || l.Height() != at {
		t.Fatalf("a header past an operation: %v at %d", err, l.Height())
	}
}

func TestCatchUpPastTheTrustPeriod(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.nextAt(int64(c.ref.Time()) + 40*int64(params.Day))
	c.next(c.grant())
	c.quiet(3)
	dir := c.t.TempDir()
	l := c.ledgerIn(dir)
	withhold := func(p *cmtPage) { p.Blocks = p.Blocks[:len(p.Blocks)-1] }
	f := c.follower(l, &source{c: c, edit: withhold}, &source{c: c})
	if ok, err := f.Step(ctx); ok || !errors.Is(err, ErrWithheld) || Fatal(err) {
		t.Fatalf("a withholding source: %v %v", ok, err)
	}
	if l.Height() != 0 {
		t.Fatalf("the catch-up wrote the live ledger: %d", l.Height())
	}
	if _, err := os.Stat(filepath.Join(dir, ledger.CatchUpFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the failed catch-up file is left: %v", err)
	}
	if err := run(t, f); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	if _, ok := l.Included(op.KeyID{}, 1); ok {
		t.Fatal("an operation from a catch-up has a known inclusion")
	}
	if err := l.Tick(uint64(c.top)+1, l.Time()+1); err != nil {
		t.Fatalf("the promoted ledger is not writable: %v", err)
	}
}

func TestCatchUpSurvivesOneLyingSource(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.nextAt(int64(c.ref.Time()) + 40*int64(params.Day))
	c.next(c.grant())
	c.quiet(2)
	l := c.ledger()
	f := c.follower(l, &source{c: c, err: fmt.Errorf("%w: a forged block", ErrDiverged)}, &source{c: c})
	if _, err := f.Until(ctx, 0, time.Second, time.Millisecond); err != nil {
		t.Fatalf("one lying source in a catch-up: %v", err)
	}
	c.same(t, l)
	l = c.ledger()
	f = c.follower(l, &source{c: c, err: fmt.Errorf("%w: a forged block", ErrDiverged)})
	if _, err := f.Until(ctx, 0, time.Second, time.Millisecond); !Fatal(err) || l.Height() != 0 {
		t.Fatalf("every source lying in a catch-up: %v at %d", err, l.Height())
	}
}

func TestCatchUpTwoCollidingSourcesTerminate(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.nextAt(int64(c.ref.Time()) + 40*int64(params.Day))
	c.next(c.grant())
	c.next(c.grant())
	c.next(c.grant())
	c.quiet(2)
	l := c.ledger()
	withholds := &source{c: c, max: 2, edit: func(p *cmtPage) { p.Blocks, p.Last = nil, c.top }}
	halfBad := &source{c: c, max: 2, edit: func(p *cmtPage) {
		if len(p.Blocks) > 1 {
			p.Blocks[1].Header.Time = c.headers[c.top].Time.Add(time.Second)
		}
	}}
	f := c.follower(l, withholds, halfBad)
	done := make(chan error, 1)
	go func() {
		_, err := f.Until(ctx, 0, time.Second, time.Millisecond)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || l.Height() != 0 {
			t.Fatalf("two colluding sources: %v at %d", err, l.Height())
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("still running after 3 s: %d withholding and %d half-bad calls", withholds.calls, halfBad.calls)
	}
}

func TestCatchUpOverPages(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.nextAt(int64(c.ref.Time()) + 40*int64(params.Day))
	for range 4 {
		c.next(c.grant())
		c.quiet(1)
	}
	l := c.ledger()
	s := &source{c: c, max: 1, err: nil}
	f := c.follower(l, s)
	for range 4 {
		if ok, err := f.Step(ctx); !ok || err != nil {
			t.Fatalf("a page of the catch-up: %v %v", ok, err)
		}
		if l.Height() != 0 {
			t.Fatalf("the live ledger moved before the head: %d", l.Height())
		}
		if err := f.Settle(c.head(c.top)); err != nil || l.Height() != 0 {
			t.Fatalf("a freshness head during a catch-up: %v at %d", err, l.Height())
		}
	}
	s.err = errors.New("down")
	if _, err := f.Step(ctx); err == nil || Fatal(err) {
		t.Fatalf("an unreachable source during a catch-up: %v", err)
	}
	s.err = nil
	if err := run(t, f); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	if s.calls != 6 {
		t.Fatalf("%d requests: a transient error restarted the catch-up", s.calls)
	}
}

func TestCatchUpIgnoresUnsignedHeaders(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.nextAt(int64(c.ref.Time()) + 40*int64(params.Day))
	for range 4 {
		c.next(c.grant())
		c.quiet(1)
	}
	l := c.ledger()
	s := &source{c: c, max: 1}
	f := c.follower(l, s)
	for range 2 {
		if ok, err := f.Step(ctx); !ok || err != nil {
			t.Fatalf("a page of the catch-up: %v %v", ok, err)
		}
	}
	if f.catch == nil {
		t.Fatal("no catch-up")
	}
	at := f.catch.Height()
	s.edit = func(p *cmtPage) {
		b := &p.Blocks[0]
		b.Header.AppHash = bytes.Repeat([]byte{7}, 32)
		b.Commit = cloneCommit(b.Commit)
		b.Commit.BlockID.Hash = b.Header.Hash()
	}
	for range 3 {
		_, err := f.Step(ctx)
		if !errors.Is(err, ErrSource) || !errors.Is(err, block.ErrSignature) || errors.Is(err, ErrWithheld) || Fatal(err) {
			t.Fatalf("an unsigned header with another state: %v", err)
		}
		if f.catch == nil || f.catch.Height() != at || slices.Contains(f.refused, true) {
			t.Fatal("an unsigned header restarted the catch-up or counted as withholding")
		}
	}
	s.edit = nil
	if err := run(t, f); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
}

func cloneCommit(c *types.Commit) *types.Commit {
	out := *c
	out.BlockID.Hash = bytes.Clone(c.BlockID.Hash)
	out.Signatures = slices.Clone(c.Signatures)
	return &out
}

func TestCatchUpPromoteIsRetried(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.nextAt(int64(c.ref.Time()) + 40*int64(params.Day))
	c.next(c.grant())
	c.next(c.grant())
	c.quiet(1)
	dir := t.TempDir()
	l := c.ledgerIn(dir)
	f := c.follower(l, &source{c: c, max: 1})
	if ok, err := f.Step(ctx); !ok || err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	var err error
	for range 4 {
		if _, err = f.Step(ctx); err != nil {
			break
		}
	}
	if err == nil || Fatal(err) || l.Height() != 0 {
		t.Fatalf("a promote that cannot write: %v at %d", err, l.Height())
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.Step(ctx); !ok || err != nil {
		t.Fatalf("a retried promote: %v %v", ok, err)
	}
	c.same(t, l)
}

func TestQuietOldLedgerTicksWithoutACatchUp(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.nextAt(int64(c.ref.Time()) + 40*int64(params.Day))
	c.quiet(2)
	dir := t.TempDir()
	l := c.ledgerIn(dir)
	if err := l.ApplyAt(1, c.txs[1], uint64(c.headers[1].Time.Unix())); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(filepath.Join(dir, ledger.BlocksFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := run(t, c.follower(l)); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	after, err := os.Stat(filepath.Join(dir, ledger.BlocksFile))
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("a quiet head was reached through a catch-up: %v", err)
	}
}

func TestCatchUpRefusesHistoryForgedWithOldKeys(t *testing.T) {
	c := newTestChain(t, 7)
	c.next(c.grant())
	c.next(c.anchorSet("a", "h"))
	c.quiet(2)
	c.nextAt(int64(c.ref.Time()) + 40*int64(params.Day))
	c.quiet(2)
	forged := func(p *cmtPage) {
		h := c.headers[2]
		txs := [][]byte{c.grant()}
		h.DataHash = types.Txs(txsOf(txs)).Hash()
		p.Blocks[1] = cmtDelivered{Header: h, Commit: c.sign(&h, set(c.after[0])), Txs: txs}
	}
	l := c.ledger()
	f := c.follower(l, &source{c: c, edit: forged}, &source{c: c})
	if _, err := f.Step(ctx); !errors.Is(err, ErrWithheld) || Fatal(err) {
		t.Fatalf("a history forged with an old key: %v", err)
	}
	if l.Height() != 0 {
		t.Fatalf("the forged history reached the live ledger: %d", l.Height())
	}
	if err := run(t, f); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
}

func TestDecodePage(t *testing.T) {
	c := busyChain(t)
	p := cmtPage{Last: c.top}
	for h := int64(1); h <= c.top; h++ {
		p.Blocks = append(p.Blocks, cmtDelivered{Header: c.headers[h], Commit: c.commits[h], Txs: c.txs[h]})
	}
	enc, err := encodePage(&p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodePage(enc)
	if err != nil || got.Last != p.Last || len(got.Blocks) != len(p.Blocks) {
		t.Fatalf("round trip: %v", err)
	}
	for i := range got.Blocks {
		hash, ok := got.Blocks[i].Header.Hash()
		if !ok || !bytes.Equal(hash[:], p.Blocks[i].Header.Hash()) || got.Blocks[i].Commit.Round != p.Blocks[i].Commit.Round ||
			!slices.EqualFunc(got.Blocks[i].Txs, p.Blocks[i].Txs, func(a, b []byte) bool { return string(a) == string(b) }) {
			t.Fatalf("block %d differs", i)
		}
	}
	for cut := range len(enc) {
		if _, err := DecodePage(enc[:cut]); err == nil {
			t.Fatalf("a page cut at %d decodes", cut)
		}
	}
	if _, err := DecodePage(append(enc, 0)); err == nil {
		t.Fatal("trailing bytes decode")
	}
}

func TestFatal(t *testing.T) {
	for _, c := range []struct {
		err   error
		fatal bool
	}{
		{ErrDiverged, true},
		{fmt.Errorf("%w: %w", ErrDiverged, ledger.ErrLog), true},
		{ledger.ErrBroken, true},
		{light.ErrLightClientAttack, true},
		{fmt.Errorf("init: %w", light.ErrConflictingHeaders{Block: &types.LightBlock{SignedHeader: &types.SignedHeader{Header: &types.Header{}}}, WitnessIndex: 1}), false},
		{light.ErrProposerPrioritiesDiverge{WitnessIndex: 1}, false},
		{fmt.Errorf("verify: %w", light.ErrOldHeaderExpired{At: time.Unix(1, 0), Now: time.Unix(2, 0)}), true},
		{ErrBlock, false},
		{context.DeadlineExceeded, false},
		{light.ErrNoWitnesses, false},
	} {
		if Fatal(c.err) != c.fatal {
			t.Errorf("%v: fatal %v", c.err, !c.fatal)
		}
	}
}

func TestSlowAnchorFailsFast(t *testing.T) {
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer s.Close()
	defer close(release)
	if _, err := NewRPC(s.URL, time.Second, 1<<20, nil, nil); err == nil {
		t.Fatal("an RPC client without TLS")
	}
	c, err := NewRPC(s.URL, 200*time.Millisecond, 1<<20, &tls.Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := lighthttp.NewWithClient("writ-test", c.c)
	start := time.Now()
	if _, err := p.LightBlock(context.Background(), 5); err == nil {
		t.Fatal("a silent anchor answered")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a silent anchor held the light client for %v", d)
	}
}

func TestHTTPBlocks(t *testing.T) {
	c := busyChain(t)
	p := cmtPage{Last: c.top}
	for h := int64(1); h <= c.top; h++ {
		if len(c.txs[h]) > 0 {
			p.Blocks = append(p.Blocks, cmtDelivered{Header: c.headers[h], Commit: c.commits[h], Txs: c.txs[h]})
		}
	}
	body, err := encodePage(&p)
	if err != nil {
		t.Fatal(err)
	}
	busy := len(p.Blocks)
	p.Blocks = append(p.Blocks, cmtDelivered{Header: c.headers[c.top], Commit: c.commits[c.top]})
	through, err := encodePage(&p)
	if err != nil {
		t.Fatal(err)
	}
	var status int
	var answer []byte
	var asked []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked, _ = io.ReadAll(r.Body)
		if r.URL.Path != "/blocks" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		w.Write(answer)
	}))
	defer srv.Close()
	hb, err := NewHTTPBlocks(srv.URL, srv.Client(), time.Second, int64(len(through)))
	if err != nil {
		t.Fatal(err)
	}
	status, answer = http.StatusOK, body
	got, err := hb.Blocks(ctx, 0, c.top)
	if err != nil || got.Last != p.Last || len(got.Blocks) != busy {
		t.Fatalf("a page: %v", err)
	}
	want := codec.AppendBool(codec.AppendUint(codec.AppendUint(codec.AppendArray(nil, 3), 0), uint64(c.top)), false)
	if string(asked) != string(want) {
		t.Fatalf("the query %x, want %x", asked, want)
	}
	if len(c.txs[c.top]) != 0 {
		t.Fatal("the chain ends with a block with transactions")
	}
	if _, err := hb.Through(ctx, 0, c.top); !errors.Is(err, ErrAnswer) {
		t.Fatalf("a page through the head without the head: %v", err)
	}
	want = codec.AppendBool(codec.AppendUint(codec.AppendUint(codec.AppendArray(nil, 3), 0), uint64(c.top)), true)
	if string(asked) != string(want) {
		t.Fatalf("the query %x, want %x", asked, want)
	}
	answer = through
	if got, err := hb.Through(ctx, 0, c.top); err != nil || got.Blocks[len(got.Blocks)-1].Header.Height != c.top {
		t.Fatalf("a page through the head: %v", err)
	}
	for _, tc := range []struct {
		name   string
		status int
		answer []byte
	}{
		{"below the base", http.StatusGone, nil},
		{"an error", http.StatusInternalServerError, body},
		{"too long", http.StatusOK, append(append([]byte(nil), through...), 0)},
		{"cut", http.StatusOK, body[:len(body)/2]},
		{"garbage", http.StatusOK, []byte{0xff}},
	} {
		status, answer = tc.status, tc.answer
		if _, err := hb.Blocks(ctx, 0, c.top); err == nil || Fatal(err) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if _, err := hb.Blocks(ctx, 5, 5); err == nil {
		t.Fatal("an empty range was asked")
	}
	if _, err := NewHTTPBlocks(srv.URL, nil, time.Second, 1); err == nil {
		t.Fatal("no client")
	}
}

func TestDecodePageDoesNotTrustCounts(t *testing.T) {
	b := codec.AppendArray(nil, 2)
	b = codec.AppendUint(b, 9)
	b = codec.AppendArray(b, 1<<20)
	b = append(b, make([]byte, 1<<20)...)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, err := DecodePage(b); err == nil {
		t.Fatal("garbage decodes")
	}
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 16<<20 {
		t.Fatalf("%d bytes allocated for a 1 MiB page with a forged count", n)
	}
}

func TestDecodePageBoundsAllocation(t *testing.T) {
	c := busyChain(t)
	hdr, err := cmtblock.Header(&c.headers[2])
	if err != nil {
		t.Fatal(err)
	}
	for _, shape := range []string{"absent votes", "empty transactions"} {
		rec := codec.AppendArray(nil, 3)
		rec = block.AppendHeader(rec, &hdr)
		rec = codec.AppendArray(rec, 4)
		rec = codec.AppendUint(codec.AppendUint(rec, 2), 0)
		rec = block.AppendID(rec, &block.ID{})
		const n = 1 << 20
		if shape == "absent votes" {
			rec = codec.AppendArray(rec, n)
			for range n {
				rec = append(rec, 0x81, 0x01)
			}
			rec = codec.AppendArray(rec, 0)
		} else {
			rec = codec.AppendArray(rec, 0)
			rec = codec.AppendArray(rec, n)
			for range n {
				rec = append(rec, 0x40)
			}
		}
		page := codec.AppendArray(nil, 2)
		page = codec.AppendUint(page, 2)
		page = append(codec.AppendArray(page, 1), rec...)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := DecodePage(page)
		runtime.ReadMemStats(&after)
		if err == nil {
			t.Fatalf("%s: a page of %d bytes decodes", shape, len(page))
		}
		if a := after.TotalAlloc - before.TotalAlloc; a > uint64(8*len(page)) {
			t.Fatalf("%s: %d bytes allocated for a page of %d", shape, a, len(page))
		}
	}
}

func TestFirstSourceIsRandom(t *testing.T) {
	c := busyChain(t)
	sources := []*source{{c: c}, {c: c}, {c: c}, {c: c}}
	all := make([]Source, len(sources))
	for i, s := range sources {
		all[i] = s
	}
	for range 100 {
		before := 0
		for _, s := range sources {
			before += s.calls
		}
		if ok, err := New(c.ledger(), c, all, c.now, trust).Step(ctx); !ok || err != nil {
			t.Fatalf("a step: %v %v", ok, err)
		}
		after := 0
		for _, s := range sources {
			after += s.calls
		}
		if after != before+1 {
			t.Fatalf("%d requests for one page", after-before)
		}
	}
	for i, s := range sources {
		if s.calls == 0 {
			t.Fatalf("source %d never came first in 100 followers", i)
		}
	}
	if New(c.ledger(), c, all[:1], c.now, trust).next != 0 {
		t.Fatal("a single source is not the first")
	}
}
