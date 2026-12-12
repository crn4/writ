package follow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/ledger"
)

const trust = 30 * 24 * time.Hour

func (c *testChain) now() time.Time { return time.Unix(int64(c.ref.Time()), 0) }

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

func (c *testChain) rooted(t *testing.T) *ledger.Ledger {
	t.Helper()
	l := c.ledger()
	if err := l.ApplyAt(1, c.txs[1], uint64(c.headers[1].Time.Unix())); err != nil {
		t.Fatal(err)
	}
	return l
}

func (c *testChain) climber(t *testing.T, l *ledger.Ledger, sources ...Through) *Pinned {
	t.Helper()
	return c.pinned(t, l, c.trust(1), c.now, sources...)
}

func climb(t *testing.T, p *Pinned, to int64) error {
	t.Helper()
	failed := 0
	for range 1000 {
		ok, err := p.Climb(ctx, to)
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
	t.Fatal("the climb never settles")
	return nil
}

func TestClimbsSparseBlocks(t *testing.T) {
	c := busyChain(t)
	l := c.rooted(t)
	s := &source{c: c}
	p := c.climber(t, l, s)
	standing(t, p, Trusted, nil)
	if err := climb(t, p, c.top); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	if s.calls != 1 {
		t.Fatalf("%d requests for one page", s.calls)
	}
	if last := p.Last(); last != c.trust(c.top) {
		t.Fatalf("the last head %d, want %d", last.Height, c.top)
	}
}

func TestQuietChainClimbsInOneRequest(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.quiet(100)
	l := c.rooted(t)
	s := &source{c: c}
	p := c.climber(t, l, s)
	if err := climb(t, p, c.top); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	calls := s.calls
	c.quiet(50)
	if ok, err := p.Climb(ctx, c.top); !ok || err != nil {
		t.Fatalf("a quiet stretch: %v %v", ok, err)
	}
	c.same(t, l)
	if s.calls != calls+1 {
		t.Fatalf("%d requests for a quiet stretch", s.calls-calls)
	}
	if ok, err := p.Climb(ctx, c.top); ok || err != nil || s.calls != calls+1 {
		t.Fatalf("at the head: %v %v", ok, err)
	}
}

func TestNonEmptyHead(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.quiet(3)
	c.next(c.grant())
	l := c.rooted(t)
	withhold := func(p *cmtPage) { p.Blocks = p.Blocks[:len(p.Blocks)-1] }
	if err := climb(t, c.climber(t, l, &source{c: c, edit: withhold}), c.top); err == nil || Fatal(err) || l.Height() != 1 {
		t.Fatalf("the head's block withheld: %v at %d", err, l.Height())
	}
	if err := climb(t, c.climber(t, l, &source{c: c}), c.top); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
}

func TestClimbsInPages(t *testing.T) {
	c := newTestChain(t, 4)
	for range 7 {
		c.next(c.grant())
		c.quiet(2)
	}
	l := c.rooted(t)
	s := &source{c: c, max: 2}
	if err := climb(t, c.climber(t, l, s), c.top); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	if s.calls != 4 {
		t.Fatalf("%d pages of two for six blocks and the head", s.calls)
	}
}

func TestLaggingHeadIsIgnored(t *testing.T) {
	c := busyChain(t)
	l := c.rooted(t)
	s := &source{c: c}
	p := c.climber(t, l, s)
	if err := climb(t, p, c.top); err != nil {
		t.Fatal(err)
	}
	calls := s.calls
	if ok, err := p.Climb(ctx, c.top-3); ok || err != nil || l.Height() != uint64(c.top) || s.calls != calls {
		t.Fatalf("a head below the ledger: %v %v at %d", ok, err, l.Height())
	}
	for _, h := range []int64{0, -1, 1<<62 + 1} {
		if ok, err := p.Climb(ctx, h); ok || !errors.Is(err, ErrBlock) {
			t.Fatalf("height %d: %v %v", h, ok, err)
		}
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

func find(p *cmtPage, h int64) *cmtDelivered {
	for i := range p.Blocks {
		if p.Blocks[i].Header.Height == h {
			return &p.Blocks[i]
		}
	}
	return nil
}

func TestRefusesBadBlocks(t *testing.T) {
	c := busyChain(t)
	ops := opBlocks(c)
	foreign := newTestChain(t, 4)
	for range ops[3] {
		foreign.next()
	}
	resign := func(b *cmtDelivered) { b.Commit = c.sign(&b.Header, set(c.after[max(b.Header.Height-2, 0)])) }
	at := func(h int64, edit func(p *cmtPage, b *cmtDelivered)) func(*cmtPage) {
		return func(p *cmtPage) {
			if b := find(p, h); b != nil {
				edit(p, b)
			}
		}
	}
	for _, tc := range []struct {
		name string
		max  int
		edit func(*cmtPage)
	}{
		{"transactions swapped", 0, at(ops[2], func(_ *cmtPage, b *cmtDelivered) { b.Txs = c.txs[ops[3]] })},
		{"a transaction dropped", 0, at(ops[2], func(_ *cmtPage, b *cmtDelivered) { b.Txs = nil })},
		{"time moved", 0, at(ops[2], func(_ *cmtPage, b *cmtDelivered) { b.Header.Time = b.Header.Time.Add(time.Second) })},
		{"the commit of another block", 0, at(ops[2], func(_ *cmtPage, b *cmtDelivered) { b.Commit = c.commits[ops[3]] })},
		{"the head without its commit", 0, at(c.top, func(_ *cmtPage, b *cmtDelivered) {
			b.Commit = cloneCommit(b.Commit)
			b.Commit.BlockID.Hash = nil
		})},
		{"the head with the commit of another block", 0, at(c.top, func(_ *cmtPage, b *cmtDelivered) { b.Commit = c.commits[c.top-1] })},
		{"the head signed by two thirds or less", 0, at(c.top, func(_ *cmtPage, b *cmtDelivered) {
			b.Commit = cloneCommit(b.Commit)
			for i := range b.Commit.Signatures[:len(b.Commit.Signatures)/3+1] {
				b.Commit.Signatures[i] = types.NewCommitSigAbsent()
			}
		})},
		{"signed by another chain's anchors", 0, at(ops[3], func(_ *cmtPage, b *cmtDelivered) {
			b.Commit = foreign.sign(&b.Header, set(foreign.after[0]))
		})},
		{"the head signed by another chain's anchors", 0, at(c.top, func(_ *cmtPage, b *cmtDelivered) {
			b.Commit = foreign.sign(&b.Header, set(foreign.after[0]))
		})},
		{"the head signed by an anchor set from before a change", 0, at(c.top, func(_ *cmtPage, b *cmtDelivered) {
			b.Commit = c.sign(&b.Header, set(c.after[0]))
		})},
		{"a header naming another anchor set", 0, at(ops[3], func(_ *cmtPage, b *cmtDelivered) {
			b.Header.ValidatorsHash = set(foreign.after[0]).Hash()
			resign(b)
		})},
		{"a header naming another next set", 0, at(ops[3], func(_ *cmtPage, b *cmtDelivered) {
			b.Header.NextValidatorsHash = set(foreign.after[0]).Hash()
			resign(b)
		})},
		{"another chain id", 0, at(ops[2], func(_ *cmtPage, b *cmtDelivered) {
			b.Header.ChainID = "writ-other"
			resign(b)
		})},
		{"a block below the asked range", 2, func(p *cmtPage) {
			if len(p.Blocks) > 0 && p.Blocks[0].Header.Height > ops[1] {
				h := ops[1]
				p.Blocks = append([]cmtDelivered{{Header: c.headers[h], Commit: c.commits[h], Txs: c.txs[h]}}, p.Blocks...)
			}
		}},
		{"a block above the page", 0, at(ops[2], func(p *cmtPage, b *cmtDelivered) { p.Last = b.Header.Height - 1 })},
		{"the page beyond the head", 0, func(p *cmtPage) { p.Last = c.top + 1 }},
		{"an empty page short of the head", 0, func(p *cmtPage) { p.Blocks, p.Last = nil, ops[1] }},
		{"a block claiming the head's height early", 0, at(ops[len(ops)-1], func(_ *cmtPage, b *cmtDelivered) {
			top := &c.headers[c.top]
			b.Header.Height, b.Header.Time, b.Header.ValidatorsHash, b.Header.NextValidatorsHash = c.top, top.Time, top.ValidatorsHash, top.NextValidatorsHash
			resign(b)
		})},
		{"time before the block before", 0, at(ops[2], func(_ *cmtPage, b *cmtDelivered) {
			b.Header.Time = c.headers[ops[1]].Time.Add(-time.Second)
			resign(b)
		})},
		{"time before the ledger's", 0, at(ops[1], func(_ *cmtPage, b *cmtDelivered) {
			b.Header.Time = c.headers[1].Time.Add(-time.Second)
			resign(b)
		})},
		{"time past the head", 0, at(ops[2], func(_ *cmtPage, b *cmtDelivered) {
			b.Header.Time = c.headers[c.top].Time.Add(time.Second)
			resign(b)
		})},
		{"the head ahead of the clock by more than the drift", 0, at(c.top, func(_ *cmtPage, b *cmtDelivered) {
			b.Header.Time = c.now().Add(drift + time.Second)
			resign(b)
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := c.rooted(t)
			bad := &source{c: c, edit: tc.edit, max: tc.max, whole: true}
			p := c.climber(t, l, bad)
			ok, err := p.Climb(ctx, c.top)
			for i := 0; ok && err == nil && i < 8; i++ {
				ok, err = p.Climb(ctx, c.top)
			}
			if Fatal(err) || err == nil || l.Height() >= uint64(c.top) {
				t.Fatalf("a lying source alone: %v %v at %d", ok, err, l.Height())
			}
			standing(t, p, Trusted, nil)
			if p.Last().Height == c.top {
				t.Fatal("a refused head is the last one")
			}
			if err := climb(t, c.climber(t, l, bad, &source{c: c}), c.top); err != nil {
				t.Fatalf("with an honest source: %v", err)
			}
			c.same(t, l)
		})
	}
}

func TestTimeRisesWithinAPage(t *testing.T) {
	c := busyChain(t)
	ops := opBlocks(c)
	same := func(p *cmtPage) {
		if b := find(p, ops[2]); b != nil {
			b.Header.Time = c.headers[ops[1]].Time
			b.Commit = c.sign(&b.Header, set(c.after[b.Header.Height-2]))
		}
	}
	l := c.rooted(t)
	p := c.climber(t, l, &source{c: c})
	n, _, err := p.f.through(ctx, &source{c: c, edit: same}, l, &Trust{Height: c.top}, aimOpen)
	if n != 1 || !errors.Is(err, ErrSource) || l.Height() != uint64(ops[1]) {
		t.Fatalf("a block with the time of the block before it: %d %v at %d", n, err, l.Height())
	}
}

func TestClimbFromBelowTheRoot(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	p := c.pinned(t, l, c.trust(13), c.now, &source{c: c})
	if ok, err := p.Climb(ctx, c.top); !ok || err != nil {
		t.Fatalf("through the trusted block to the head: %v %v", ok, err)
	}
	standing(t, p, Trusted, nil)
	c.same(t, l)
	other := c.trust(13)
	other.Hash[0] ^= 1
	l = c.ledger()
	p = c.pinned(t, l, other, c.now, &source{c: c})
	if _, err := p.Climb(ctx, c.top); !errors.Is(err, ErrRoot) {
		t.Fatalf("another trusted block: %v", err)
	}
	standing(t, p, Refused, ErrRoot)
	untouched(t, l)
}

func TestHeadWithinTheDrift(t *testing.T) {
	c := busyChain(t)
	l := c.rooted(t)
	clock := c.now().Add(-drift)
	p, err := NewPinned(l, c.trust(1), []Through{&source{c: c}}, func() time.Time { return clock }, trust, drift)
	if err != nil {
		t.Fatal(err)
	}
	if err := climb(t, p, c.top); err != nil {
		t.Fatalf("the head as far ahead of the clock as the drift: %v", err)
	}
	c.same(t, l)
	clock = c.now().Add(-drift - time.Second)
	c.quiet(1)
	_, err = p.Climb(ctx, c.top)
	if !errors.Is(err, ErrAhead) || !errors.Is(err, ErrSource) || Fatal(err) || !strings.Contains(err.Error(), "follow: a block ahead of the node's clock") || strings.Contains(err.Error(), "do not verify") {
		t.Fatalf("the head ahead of the clock by more than the drift: %v", err)
	}
	weak, err := NewPinned(c.rooted(t), c.trust(1), []Through{&source{c: c, edit: weakAt(c, c.top)}}, func() time.Time { return clock }, trust, drift)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = weak.Climb(ctx, c.top); !errors.Is(err, ErrSource) || errors.Is(err, ErrAhead) || Fatal(err) {
		t.Fatalf("a head ahead of the clock that its anchors did not sign: %v", err)
	}
}

func weakened(cm *types.Commit) *types.Commit {
	cm = cloneCommit(cm)
	for i := range cm.Signatures[:len(cm.Signatures)/3+1] {
		cm.Signatures[i] = types.NewCommitSigAbsent()
	}
	return cm
}

func weakAt(c *testChain, h int64) func(*cmtPage) {
	return func(p *cmtPage) {
		for i := range p.Blocks {
			if b := &p.Blocks[i]; b.Header.Height == h {
				b.Commit = weakened(b.Commit)
			}
		}
	}
}

func headTo(p *Pinned, c *testChain) error {
	var h [32]byte
	copy(h[:], c.headers[c.top].Hash())
	var err error
	for range 8 {
		if _, err = p.Head(ctx, uint64(c.top), h); err == nil || Fatal(err) {
			return err
		}
	}
	return err
}

func TestHeadWithoutALiveTime(t *testing.T) {
	c := busyChain(t)
	rootTime := c.rooted(t).Time()
	span := c.now().Sub(time.Unix(int64(rootTime), 0))
	if span <= 2*time.Second {
		t.Fatalf("the chain spans %v", span)
	}
	frozen := func() time.Time { return time.Unix(int64(rootTime), 0) }
	for _, tc := range []struct {
		name  string
		trust time.Duration
		grant uint64
		live  bool
		want  error
	}{
		{"within the trusting period and the drift after the last grant", span - drift, rootTime, false, nil},
		{"past the trusting period and the drift after the last grant", span - drift - time.Second, rootTime, false, ErrOld},
		{"within them after a later grant", span - drift - time.Second, rootTime + 1, false, nil},
		{"no grant gives no bound but the clock", span, 0, false, ErrSource},
		{"a live time bounds by the clock and the drift", span, rootTime, true, ErrSource},
	} {
		for _, byHead := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s by head %v", tc.name, byHead), func(t *testing.T) {
				l := c.rooted(t)
				start := func() *Pinned {
					p, err := NewPinned(l, c.trust(1), []Through{&source{c: c}}, frozen, tc.trust, drift)
					if err != nil {
						t.Fatal(err)
					}
					p.SetBase(func() uint64 { return tc.grant })
					p.SetLive(func() bool { return tc.live })
					return p
				}
				to := func(p *Pinned) error {
					if byHead {
						return headTo(p, c)
					}
					return climb(t, p, c.top)
				}
				p := start()
				err := to(p)
				if p.f.since != 0 {
					t.Fatalf("the climb left its bound %d set", p.f.since)
				}
				switch {
				case tc.want == nil:
					if err != nil {
						t.Fatalf("climb: %v", err)
					}
					c.same(t, l)
				case errors.Is(tc.want, ErrOld):
					if !errors.Is(err, ErrOld) || !Fatal(err) {
						t.Fatalf("climb: %v, want %v", err, ErrOld)
					}
					standing(t, p, Refused, ErrOld)
					moved := l.Height()
					if err := to(start()); !errors.Is(err, ErrOld) || l.Height() != moved {
						t.Fatalf("after a restart the climb went on from %d to %d: %v", moved, l.Height(), err)
					}
				default:
					if !errors.Is(err, tc.want) || Fatal(err) || l.Height() == uint64(c.top) {
						t.Fatalf("climb: %v, want %v", err, tc.want)
					}
				}
			})
		}
	}
}

func TestUnsignedStateIsNotWithholding(t *testing.T) {
	c := busyChain(t)
	for _, at := range []int{1, -1} {
		edit := func(p *cmtPage) {
			b := &p.Blocks[(at+len(p.Blocks))%len(p.Blocks)]
			b.Header.AppHash = bytes.Repeat([]byte{7}, 32)
			b.Commit = cloneCommit(b.Commit)
			b.Commit.BlockID.Hash = b.Header.Hash()
		}
		_, err := c.climber(t, c.rooted(t), &source{c: c, edit: edit}).Climb(ctx, c.top)
		if !errors.Is(err, ErrSource) || !errors.Is(err, block.ErrSignature) || errors.Is(err, ErrWithheld) {
			t.Fatalf("block %d: a header its commit does not sign, with another state: %v", at, err)
		}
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
		l := c.rooted(t)
		p := c.climber(t, l, &source{c: c})
		if err := climb(t, p, at); err != nil || l.Height() != uint64(at) {
			t.Fatalf("up to %d: %v at %d", at, err, l.Height())
		}
		edit := func(p *cmtPage) {
			p.Blocks = append([]cmtDelivered{{Header: c.headers[again], Commit: c.commits[again], Txs: c.txs[again]}}, p.Blocks...)
		}
		n, _, err := p.f.through(ctx, &source{c: c, edit: edit}, l, &Trust{Height: top}, aimOpen)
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
	l := c.rooted(t)
	s := &source{c: c}
	if ok, err := c.climber(t, l, s).Climb(ctx, c.top); !ok || err != nil || s.calls != 1 {
		t.Fatalf("one page: %v %v after %d requests", ok, err, s.calls)
	}
	c.same(t, l)
}

func TestWithheldBlocks(t *testing.T) {
	c := busyChain(t)
	ops := opBlocks(c)
	for _, at := range []int64{ops[1], ops[2], ops[len(ops)-1]} {
		t.Run(fmt.Sprint(at), func(t *testing.T) {
			withhold := func(p *cmtPage) {
				p.Blocks = slices.DeleteFunc(p.Blocks, func(d cmtDelivered) bool { return d.Header.Height == at })
			}
			l := c.rooted(t)
			if !slices.Equal(c.after[at], c.after[at-1]) {
				err := climb(t, c.climber(t, l, &source{c: c, edit: withhold}), c.top)
				if err == nil || Fatal(err) || l.Height() >= uint64(at) {
					t.Fatalf("an anchor set change withheld by the only source: %v at %d", err, l.Height())
				}
				if err := climb(t, c.climber(t, l, &source{c: c, edit: withhold}, &source{c: c}), c.top); err != nil {
					t.Fatal(err)
				}
				c.same(t, l)
				return
			}
			p := c.climber(t, l, &source{c: c, edit: withhold})
			if err := climb(t, p, c.top); !errors.Is(err, ErrDiverged) || l.Height() >= uint64(at) {
				t.Fatalf("withheld by the only source: %v at %d", err, l.Height())
			}
			standing(t, p, Refused, ErrDiverged)
			l = c.rooted(t)
			p = c.climber(t, l, &source{c: c, edit: withhold}, &source{c: c, edit: withhold}, &source{c: c, err: errors.New("down")})
			for range 6 {
				if _, err := p.Climb(ctx, c.top); Fatal(err) {
					t.Fatalf("an unreachable source counted as agreeing: %v", err)
				}
			}
			p = c.climber(t, l, &source{c: c, edit: withhold}, &source{c: c, edit: withhold})
			if _, err := p.Climb(ctx, c.top); !errors.Is(err, ErrDiverged) {
				t.Fatalf("withheld by both: %v", err)
			}
			p = c.climber(t, l, &source{c: c, edit: withhold}, &source{c: c, err: errors.New("down")})
			for range 2 {
				if _, err := p.Climb(ctx, c.top); err == nil || Fatal(err) {
					t.Fatalf("withheld by one, the other down: %v", err)
				}
			}
			if err := climb(t, c.climber(t, l, &source{c: c, edit: withhold}, &source{c: c}), c.top); err != nil {
				t.Fatal(err)
			}
			c.same(t, l)
		})
	}
}

func TestKeepsBlocksBeforeABadOne(t *testing.T) {
	c := busyChain(t)
	ops := opBlocks(c)
	l := c.rooted(t)
	bad := &source{c: c, edit: func(p *cmtPage) {
		if b := find(p, ops[3]); b != nil {
			b.Txs = nil
		}
	}}
	ok, err := c.climber(t, l, bad).Climb(ctx, c.top)
	if !ok || !errors.Is(err, ErrSource) || l.Height() != uint64(ops[2]) {
		t.Fatalf("a bad third block: %v %v at %d", ok, err, l.Height())
	}
	if err := climb(t, c.climber(t, l, &source{c: c}), c.top); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
}

func TestUnreachableSourcesRotate(t *testing.T) {
	c := busyChain(t)
	l := c.rooted(t)
	down := &source{c: c, err: errors.New("down")}
	if ok, err := c.climber(t, l, down).Climb(ctx, c.top); ok || err == nil || Fatal(err) {
		t.Fatalf("the only source down: %v %v", ok, err)
	}
	good := &source{c: c}
	if err := climb(t, c.climber(t, l, down, good), c.top); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
}

type stuck struct{}

func (stuck) Through(ctx context.Context, _, _ int64) (Page, error) {
	<-ctx.Done()
	return Page{}, ctx.Err()
}

func TestClimbTimeoutIsNotAMissingBlock(t *testing.T) {
	c := busyChain(t)
	l := c.rooted(t)
	sctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	p := c.climber(t, l, stuck{}, stuck{})
	if ok, err := p.Climb(sctx, c.top); ok || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrBlock) || Fatal(err) {
		t.Fatalf("a climb that ran out of time: %v %v", ok, err)
	}
	standing(t, p, Trusted, nil)
}

func TestClimbAsksASecondSource(t *testing.T) {
	c := busyChain(t)
	edit := func(sign bool) func(*cmtPage) {
		return func(p *cmtPage) {
			for i := range p.Blocks {
				if d := &p.Blocks[i]; d.Header.Height == c.top {
					d.Header.LastResultsHash = bytes.Repeat([]byte{7}, 32)
					if sign {
						d.Commit = c.sign(&d.Header, set(c.after[c.top-2]))
					}
				}
			}
		}
	}
	for _, tc := range []struct {
		name    string
		witness *source
		want    error
	}{
		{"the same head", &source{c: c}, nil},
		{"a witness down", &source{c: c, err: errors.New("down")}, nil},
		{"another head it does not sign", &source{c: c, edit: edit(false)}, nil},
		{"another signed head", &source{c: c, edit: edit(true)}, ErrConflict},
		{"a signed block of another height", &source{c: c, edit: func(p *cmtPage) {
			for i := range p.Blocks {
				if d := &p.Blocks[i]; d.Header.Height == c.top {
					d.Header = c.headers[c.top-1]
					d.Commit = c.sign(&d.Header, set(c.after[c.top-2]))
				}
			}
		}}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := c.rooted(t)
			p := c.climber(t, l, &source{c: c}, tc.witness)
			_, err := p.Climb(ctx, c.top)
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			if tc.witness.calls != 1 || tc.witness.err == nil && (len(tc.witness.asked) != 1 || tc.witness.asked[0] != c.top) {
				t.Fatalf("the witness was asked %d times for %v", tc.witness.calls, tc.witness.asked)
			}
			if tc.want != nil {
				standing(t, p, Refused, tc.want)
				if p.Last().Height == c.top {
					t.Fatal("a disputed head is the last one")
				}
				return
			}
			standing(t, p, Trusted, nil)
			c.same(t, l)
		})
	}
	l := c.rooted(t)
	p := c.climber(t, l, &source{c: c}, stuck{})
	p.SetWitness(20 * time.Millisecond)
	start := time.Now()
	bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if ok, err := p.Climb(bounded, c.top); !ok || err != nil || time.Since(start) > time.Second {
		t.Fatalf("a witness that never answers: %v %v after %v", ok, err, time.Since(start))
	}
	c.same(t, l)
	alone := &source{c: c}
	if err := climb(t, c.climber(t, c.rooted(t), alone), c.top); err != nil || len(alone.asked) != 1 {
		t.Fatalf("a single source is asked again: %v %v", err, alone.asked)
	}
}

func TestResume(t *testing.T) {
	c := busyChain(t)
	at := int64(20)
	if len(c.txs[at]) == 0 {
		t.Fatal("the chain changed")
	}
	l := c.rooted(t)
	if err := climb(t, c.climber(t, l, &source{c: c}), at); err != nil {
		t.Fatal(err)
	}
	head := c.trust(at)
	other := head
	other.Hash[0] ^= 1
	for _, tc := range []struct {
		name string
		l    *ledger.Ledger
		root Trust
		t    Trust
		ok   bool
	}{
		{"the ledger's head", l, c.trust(1), head, true},
		{"another height", l, c.trust(1), c.trust(at - 1), false},
		{"no height", c.ledger(), c.trust(1), Trust{}, false},
		{"a ledger below its trusted block", c.rooted(t), c.trust(at), c.trust(1), false},
		{"another hash at the head", l, c.trust(1), other, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &source{c: c}
			p := c.pinned(t, tc.l, tc.root, c.now, s)
			if got := p.Resume(tc.t); got != tc.ok {
				t.Fatalf("resumed %v", got)
			}
			if !tc.ok {
				return
			}
			if p.Resume(tc.t) {
				t.Fatal("resumed twice")
			}
			h, err := c.fresh(t, p, at)
			if tc.t == head {
				if err != nil || h.Time != uint64(c.headers[at].Time.Unix()) || s.calls != 0 {
					t.Fatalf("the resumed head: %+v %v after %d calls", h, err, s.calls)
				}
				return
			}
			if err == nil {
				t.Fatal("the honest head against a resumed other hash")
			}
		})
	}
}

func TestFirstSourceIsRandom(t *testing.T) {
	c := busyChain(t)
	sources := []*source{{c: c}, {c: c}, {c: c}, {c: c}}
	all := make([]Through, len(sources))
	for i, s := range sources {
		all[i] = s
	}
	firsts := make([]int, len(sources))
	for range 100 {
		l := c.rooted(t)
		p, err := NewPinned(l, c.trust(1), all[:1], c.now, trust, drift)
		if err != nil || p.next != 0 {
			t.Fatal("a single source is not the first")
		}
		if p, err = NewPinned(l, c.trust(1), all, c.now, trust, drift); err != nil {
			t.Fatal(err)
		}
		first := p.next
		before := sources[first].calls
		if ok, err := p.Climb(ctx, c.top); !ok || err != nil || sources[first].calls != before+1 {
			t.Fatalf("a climb from source %d: %v %v", first, ok, err)
		}
		firsts[first]++
	}
	for i, n := range firsts {
		if n == 0 {
			t.Fatalf("source %d never came first in 100 climbs", i)
		}
	}
}

func cloneCommit(c *types.Commit) *types.Commit {
	out := *c
	out.BlockID.Hash = bytes.Clone(c.BlockID.Hash)
	out.Signatures = slices.Clone(c.Signatures)
	return &out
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
		{fmt.Errorf("init: %w", ErrConflict), true},
		{fmt.Errorf("verify: %w", ErrExpired), true},
		{ErrRoot, true},
		{ErrOld, true},
		{ErrBlock, false},
		{ErrSource, false},
		{ErrWithheld, false},
		{fmt.Errorf("%w: %w", ErrPending, ErrSource), false},
		{context.DeadlineExceeded, false},
	} {
		if Fatal(c.err) != c.fatal {
			t.Errorf("%v: fatal %v", c.err, !c.fatal)
		}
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
	if len(c.txs[c.top]) != 0 {
		t.Fatal("the chain ends with a block with transactions")
	}
	if _, err := hb.Through(ctx, 0, c.top); !errors.Is(err, ErrAnswer) {
		t.Fatalf("a page through the head without the head: %v", err)
	}
	want := codec.AppendBool(codec.AppendUint(codec.AppendUint(codec.AppendArray(nil, 3), 0), uint64(c.top)), true)
	if string(asked) != string(want) {
		t.Fatalf("the query %x, want %x", asked, want)
	}
	answer = through
	if got, err := hb.Through(ctx, 0, c.top); err != nil || got.Last != p.Last || len(got.Blocks) != busy+1 || got.Blocks[len(got.Blocks)-1].Header.Height != c.top {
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
		if _, err := hb.Through(ctx, 0, c.top); err == nil || Fatal(err) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if _, err := hb.Through(ctx, 5, 5); err == nil {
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
