package follow

import (
	"bytes"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/ledger"
)

func (c *testChain) trust(h int64) Trust {
	c.t.Helper()
	hash, ok := c.head(h).Hash()
	if !ok {
		c.t.Fatal("no hash")
	}
	return Trust{Height: h, Hash: hash}
}

func (c *testChain) pinned(t *testing.T, l *ledger.Ledger, root Trust, now func() time.Time, sources ...Through) *Pinned {
	t.Helper()
	p, err := NewPinned(l, root, sources, now, trust, drift)
	if err != nil {
		t.Fatal(err)
	}
	p.next = 0
	return p
}

func (c *testChain) at(h int64) func() time.Time {
	return func() time.Time { return c.headers[h].Time }
}

func (c *testChain) fresh(t *testing.T, p *Pinned, h int64) (fresh.Head, error) {
	t.Helper()
	tr := c.trust(h)
	return p.Head(ctx, uint64(h), tr.Hash)
}

func standing(t *testing.T, p *Pinned, want Standing, wantErr error) {
	t.Helper()
	got, err := p.Standing()
	if got != want || !errors.Is(err, wantErr) || (wantErr == nil) != (err == nil) {
		t.Fatalf("standing %d (%v), want %d (%v)", got, err, want, wantErr)
	}
}

func untouched(t *testing.T, l *ledger.Ledger) {
	t.Helper()
	if l.Height() != 0 {
		t.Fatalf("the ledger moved to %d before its trusted block", l.Height())
	}
}

func TestPinnedRoot(t *testing.T) {
	c := busyChain(t)
	empty, full := int64(5), int64(13)
	if len(c.txs[empty]) != 0 || len(c.txs[full]) == 0 {
		t.Fatal("the chain changed")
	}
	other := c.trust(full)
	other.Hash[0] ^= 1
	for _, tc := range []struct {
		name   string
		root   Trust
		max    int
		now    func() time.Time
		head   int64
		err    error
		state  Standing
		reason error
		height int64
	}{
		{"a trusted block with transactions", c.trust(full), 0, c.now, c.top, nil, Trusted, nil, c.top},
		{"an empty trusted block", c.trust(empty), 0, c.now, c.top, nil, Trusted, nil, c.top},
		{"the trusted block itself", c.trust(empty), 0, c.now, empty, nil, Trusted, nil, empty},
		{"the trusted block over pages", c.trust(c.top), 1, c.now, c.top, nil, Trusted, nil, c.top},
		{"the head below the trusted block", c.trust(full), 0, c.now, 7, ErrBlock, Trusted, nil, full},
		{"another hash at the trusted height", other, 0, c.now, c.top, ErrRoot, Refused, ErrRoot, 0},
		{"another hash at an empty trusted height", Trust{Height: empty, Hash: other.Hash}, 0, c.now, c.top, ErrRoot, Refused, ErrRoot, 0},
		{"a trusted block older than the trusting period", c.trust(full), 0, func() time.Time { return c.headers[full].Time.Add(trust) }, c.top, ErrExpired, Refused, ErrExpired, 0},
		{"a trusted block just within the trusting period", c.trust(full), 0, func() time.Time { return c.headers[full].Time.Add(trust - time.Second) }, full, nil, Trusted, nil, full},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := c.ledger()
			s := &source{c: c, max: tc.max}
			p := c.pinned(t, l, tc.root, tc.now, s)
			standing(t, p, Pending, nil)
			h, err := c.fresh(t, p, tc.head)
			if !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
				t.Fatalf("%v, want %v", err, tc.err)
			}
			standing(t, p, tc.state, tc.reason)
			if int64(l.Height()) != tc.height {
				t.Fatalf("ledger at %d, want %d", l.Height(), tc.height)
			}
			if len(s.asked) == 0 || s.asked[0] != tc.root.Height {
				t.Fatalf("asked %v first, not the trusted block", s.asked)
			}
			if err != nil {
				return
			}
			if h.Height != uint64(tc.head) || h.Time != uint64(c.headers[tc.head].Time.Unix()) || l.Time() != h.Time {
				t.Fatalf("head %+v, ledger time %d", h, l.Time())
			}
			if tc.head == c.top {
				c.same(t, l)
			}
		})
	}
}

func TestPinnedHeadsWithinTheDrift(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	clock := c.now()
	p := c.pinned(t, l, c.trust(c.top), func() time.Time { return clock }, &source{c: c})
	if _, err := c.fresh(t, p, c.top); err != nil {
		t.Fatal(err)
	}
	at := c.top - 1
	clock = c.headers[at].Time.Add(-drift)
	if h, err := c.fresh(t, p, at); err != nil || h.Height != uint64(at) {
		t.Fatalf("a lagging head as far ahead of the clock as the drift: %+v %v", h, err)
	}
	clock = clock.Add(-time.Second)
	if _, err := c.fresh(t, p, at); !errors.Is(err, ErrAhead) || Fatal(err) {
		t.Fatalf("a lagging head ahead of the clock by more than the drift: %v", err)
	}
	standing(t, p, Trusted, nil)
	weak := c.pinned(t, l, c.trust(c.top), func() time.Time { return clock }, &source{c: c, edit: weakAt(c, at)})
	if _, err := c.fresh(t, weak, c.top); err != nil {
		t.Fatal(err)
	}
	if _, err := c.fresh(t, weak, at); !errors.Is(err, ErrSource) || errors.Is(err, ErrAhead) || Fatal(err) {
		t.Fatalf("a lagging head ahead of the clock that its anchors did not sign: %v", err)
	}
}

func TestPinnedRefusalSticks(t *testing.T) {
	c := busyChain(t)
	other := c.trust(13)
	other.Hash[5] ^= 1
	l := c.ledger()
	s := &source{c: c}
	p := c.pinned(t, l, other, c.now, s)
	if _, err := c.fresh(t, p, c.top); !errors.Is(err, ErrRoot) || !Fatal(err) {
		t.Fatalf("another trusted block: %v", err)
	}
	calls := s.calls
	if _, err := c.fresh(t, p, c.top); !errors.Is(err, ErrRoot) || s.calls != calls {
		t.Fatalf("asked again after a refusal: %v, %d calls", err, s.calls-calls)
	}
	untouched(t, l)
	if again := c.pinned(t, l, c.trust(13), c.now, &source{c: c}); func() bool { _, err := c.fresh(t, again, c.top); return err != nil }() {
		t.Fatal("the ledger was spoiled by the refused climb")
	}
}

func TestPinnedUnsignedTrustedBlock(t *testing.T) {
	c := busyChain(t)
	root := c.trust(13)
	forged := &source{c: c, edit: func(p *cmtPage) {
		for i := range p.Blocks {
			if p.Blocks[i].Header.Height == root.Height {
				p.Blocks[i].Header.AppHash = make([]byte, 32)
			}
		}
	}}
	l := c.ledger()
	p := c.pinned(t, l, root, c.now, forged)
	if _, err := c.fresh(t, p, c.top); err == nil || Fatal(err) || !errors.Is(err, ErrPending) {
		t.Fatalf("an unsigned block at the trusted height: %v", err)
	}
	standing(t, p, Pending, nil)
	untouched(t, l)
	p.sources = append(p.sources, &source{c: c})
	if _, err := c.fresh(t, p, c.top); err != nil {
		t.Fatalf("an honest source after a forging one: %v", err)
	}
	standing(t, p, Trusted, nil)
	c.same(t, l)
}

func TestPinnedLedgerPastTheTrustedBlock(t *testing.T) {
	c := busyChain(t)
	dir := t.TempDir()
	l := c.ledgerIn(dir)
	p := c.pinned(t, l, c.trust(13), c.now, &source{c: c})
	if _, err := c.fresh(t, p, 20); err != nil {
		t.Fatal(err)
	}
	reopen := func() *ledger.Ledger {
		l, err := ledger.Open(dir, fold.Ed25519P256{})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	l = reopen()
	if l.Height() != 20 {
		t.Fatalf("reopened at %d", l.Height())
	}
	s := &source{c: c}
	p = c.pinned(t, l, c.trust(13), c.now, s)
	standing(t, p, Trusted, nil)
	if _, err := c.fresh(t, p, c.top); err != nil || len(s.asked) != 1 || s.asked[0] != c.top {
		t.Fatalf("a recent ledger past the trusted block: %v, asked %v", err, s.asked)
	}
	c.same(t, l)

	l = reopen()
	late := func() time.Time { return c.headers[c.top].Time.Add(trust) }
	s = &source{c: c}
	p = c.pinned(t, l, c.trust(13), late, s)
	if _, err := c.fresh(t, p, c.top); !errors.Is(err, ErrOld) || s.calls != 0 {
		t.Fatalf("a ledger older than the trusting period: %v after %d calls", err, s.calls)
	}
	standing(t, p, Refused, ErrOld)
	l = reopen()
	s = &source{c: c}
	p = c.pinned(t, l, c.trust(13), late, s)
	p.SetBase(func() uint64 { return uint64(late().Add(-time.Hour).Unix()) })
	if _, err := c.fresh(t, p, c.top); errors.Is(err, ErrOld) {
		t.Fatalf("an old ledger with a recent grant: %v", err)
	}
	l = reopen()
	p = c.pinned(t, l, c.trust(13), func() time.Time { return c.headers[c.top].Time.Add(trust - time.Second) }, &source{c: c})
	standing(t, p, Trusted, nil)
}

func TestPinnedAges(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	now := c.at(20)
	p := c.pinned(t, l, c.trust(13), func() time.Time { return now() }, &source{c: c})
	if _, err := c.fresh(t, p, 20); err != nil {
		t.Fatal(err)
	}
	now = func() time.Time { return c.headers[20].Time.Add(trust) }
	if _, err := c.fresh(t, p, c.top); !errors.Is(err, ErrOld) {
		t.Fatalf("a ledger that aged past the trusting period: %v", err)
	}
	standing(t, p, Refused, ErrOld)
}

func TestPinnedHeads(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	s := &source{c: c}
	p := c.pinned(t, l, c.trust(7), c.now, s)
	if _, err := c.fresh(t, p, 7); err != nil {
		t.Fatal(err)
	}
	wrong := c.trust(c.top)
	wrong.Hash[3] ^= 1
	if _, err := p.Head(ctx, uint64(c.top), wrong.Hash); !errors.Is(err, ErrSource) || l.Height() != 7 {
		t.Fatalf("a head with another hash: %v at %d", err, l.Height())
	}
	standing(t, p, Trusted, nil)
	if _, err := c.fresh(t, p, 20); err != nil || l.Height() != 20 {
		t.Fatalf("to 20: %v at %d", err, l.Height())
	}
	calls := s.calls
	if h, err := c.fresh(t, p, 20); err != nil || h.Height != 20 || s.calls != calls {
		t.Fatalf("the same head again: %+v %v after %d calls", h, err, s.calls-calls)
	}
	if _, err := c.fresh(t, p, 14); !errors.Is(err, ErrBlock) {
		t.Fatalf("a head below the ledger: %v", err)
	}
	if _, err := p.Head(ctx, 0, wrong.Hash); !errors.Is(err, ErrBlock) {
		t.Fatalf("height 0: %v", err)
	}
	if _, err := c.fresh(t, p, c.top); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
	calls = s.calls
	if h, err := c.fresh(t, p, c.top-1); err != nil || h.Height != uint64(c.top-1) || h.Time != uint64(c.headers[c.top-1].Time.Unix()) || s.calls != calls+1 {
		t.Fatalf("a lagging anchor's head below the ledger: %+v %v", h, err)
	}
	lag := c.trust(c.top - 1)
	lag.Hash[0] ^= 1
	if _, err := p.Head(ctx, uint64(c.top-1), lag.Hash); !errors.Is(err, ErrSource) {
		t.Fatalf("a lagging head with another hash: %v", err)
	}
	if _, err := c.fresh(t, p, 20); !errors.Is(err, ErrBlock) {
		t.Fatalf("a head below a block that changed the state: %v", err)
	}
	if h, err := c.fresh(t, p, c.top); err != nil || h.Height != uint64(c.top) {
		t.Fatalf("the last head after a lagging one: %+v %v", h, err)
	}
	c.same(t, l)
	s.edit = func(p *cmtPage) {
		for i := range p.Blocks {
			p.Blocks[i].Header.AppHash = make([]byte, 32)
		}
	}
	forged, err := cmtblock.Header(&c.headers[c.top-2])
	if err != nil {
		t.Fatal(err)
	}
	forged.AppHash = make([]byte, 32)
	fh, _ := forged.Hash()
	if _, err := p.Head(ctx, uint64(c.top-2), fh); !errors.Is(err, ErrSource) {
		t.Fatalf("a lagging head the anchors did not sign: %v", err)
	}
	for _, tc := range []struct {
		name string
		at   int64
		edit func(h *types.Header)
		want error
	}{
		{"another state", c.top - 3, func(h *types.Header) { h.AppHash = make([]byte, 32) }, ErrBlock},
		{"a time after the ledger's", c.top - 3, func(h *types.Header) { h.Time = c.headers[c.top].Time.Add(time.Second) }, ErrSource},
		{"a second signed block at the last head", c.top, func(h *types.Header) { h.LastResultsHash = bytes.Repeat([]byte{9}, 32) }, ErrConflict},
	} {
		h := tc.at
		var signed types.Header
		s.edit = func(p *cmtPage) {
			for i := range p.Blocks {
				if d := &p.Blocks[i]; d.Header.Height == h {
					tc.edit(&d.Header)
					d.Commit = c.sign(&d.Header, set(c.after[h-2]))
					signed = d.Header
				}
			}
		}
		edited := c.headers[h]
		tc.edit(&edited)
		bh, err := cmtblock.Header(&edited)
		if err != nil {
			t.Fatal(err)
		}
		hash, _ := bh.Hash()
		if _, err := p.Head(ctx, uint64(h), hash); !errors.Is(err, tc.want) {
			t.Fatalf("a signed lagging head with %s: %v (%d)", tc.name, err, signed.Height)
		}
	}
	standing(t, p, Refused, ErrConflict)
	c.same(t, l)
}

func TestPinnedHeadMustBeSigned(t *testing.T) {
	for _, tc := range []struct {
		name string
		top  int64
		edit func(d *cmtDelivered)
	}{
		{"an empty head without its commit", 25, func(d *cmtDelivered) { d.Commit = cloneCommit(d.Commit); d.Commit.BlockID.Hash = nil }},
		{"an empty head with another state", 25, func(d *cmtDelivered) { d.Header.AppHash = make([]byte, 32) }},
		{"an empty head with another time", 25, func(d *cmtDelivered) { d.Header.Time = d.Header.Time.Add(time.Second) }},
		{"a head with transactions and another state", 20, func(d *cmtDelivered) { d.Header.AppHash = make([]byte, 32) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := busyChain(t)
			l := c.ledger()
			var forged *cmtDelivered
			s := &source{c: c, edit: func(p *cmtPage) {
				for i := range p.Blocks {
					if d := &p.Blocks[i]; d.Header.Height == tc.top {
						tc.edit(d)
						forged = d
					}
				}
			}}
			p := c.pinned(t, l, c.trust(14), c.now, s)
			if _, err := c.fresh(t, p, 14); err != nil {
				t.Fatal(err)
			}
			if _, err := c.fresh(t, p, tc.top); err == nil {
				t.Fatal("the honest hash with a forged block")
			}
			hdr, err := cmtblock.Header(&forged.Header)
			if err != nil {
				t.Fatal(err)
			}
			hash, ok := hdr.Hash()
			if !ok {
				t.Fatal("no hash")
			}
			if _, err := p.Head(ctx, uint64(tc.top), hash); err == nil || Fatal(err) {
				t.Fatalf("a head the anchors did not sign: %v", err)
			}
			if l.Height() >= uint64(tc.top) {
				t.Fatalf("the ledger moved to %d", l.Height())
			}
			standing(t, p, Trusted, nil)
		})
	}
}

func TestPinnedWithheld(t *testing.T) {
	c := busyChain(t)
	skip := func(at int64) *source {
		return &source{c: c, edit: func(p *cmtPage) {
			p.Blocks = slices.DeleteFunc(p.Blocks, func(d cmtDelivered) bool { return d.Header.Height == at })
		}}
	}
	l := c.ledger()
	p := c.pinned(t, l, c.trust(7), c.now, skip(13), skip(13))
	if _, err := c.fresh(t, p, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := c.fresh(t, p, c.top); !errors.Is(err, ErrDiverged) || !Fatal(err) {
		t.Fatalf("every source withholds: %v", err)
	}
	standing(t, p, Refused, ErrDiverged)

	l = c.ledger()
	p = c.pinned(t, l, c.trust(7), c.now, skip(20))
	if _, err := c.fresh(t, p, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := c.fresh(t, p, c.top); !errors.Is(err, ErrDiverged) || l.Height() >= uint64(c.top) {
		t.Fatalf("the last block with transactions withheld before an empty head: %v at %d", err, l.Height())
	}

	l = c.ledger()
	p = c.pinned(t, l, c.trust(7), c.now, skip(13), &source{c: c})
	if _, err := c.fresh(t, p, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := c.fresh(t, p, c.top); err != nil {
		t.Fatalf("one source withholds: %v", err)
	}
	c.same(t, l)

	l = c.ledger()
	p = c.pinned(t, l, c.trust(c.top), c.now, skip(13))
	if _, err := c.fresh(t, p, c.top); errors.Is(err, ErrDiverged) || Fatal(err) || !errors.Is(err, ErrWithheld) {
		t.Fatalf("withheld below the trusted block: %v", err)
	}
	standing(t, p, Pending, nil)
	untouched(t, l)
	p.sources = []Through{&source{c: c}}
	if _, err := c.fresh(t, p, c.top); err != nil {
		t.Fatal(err)
	}
	c.same(t, l)
}

func TestPinnedConfig(t *testing.T) {
	c := newTestChain(t, 1)
	l := c.ledger()
	s := []Through{&source{c: c}}
	for _, tc := range []struct {
		name    string
		l       *ledger.Ledger
		root    Trust
		sources []Through
		now     func() time.Time
		trust   time.Duration
		drift   time.Duration
	}{
		{"no ledger", nil, Trust{Height: 1}, s, time.Now, trust, drift},
		{"no trusted height", l, Trust{}, s, time.Now, trust, drift},
		{"no sources", l, Trust{Height: 1}, nil, time.Now, trust, drift},
		{"no clock", l, Trust{Height: 1}, s, nil, trust, drift},
		{"no trusting period", l, Trust{Height: 1}, s, time.Now, 0, drift},
		{"no clock drift", l, Trust{Height: 1}, s, time.Now, trust, 0},
	} {
		if _, err := NewPinned(tc.l, tc.root, tc.sources, tc.now, tc.trust, tc.drift); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestPinnedRootConflictFromOneSource(t *testing.T) {
	c := busyChain(t)
	root := c.trust(13)
	liar := &source{c: c, edit: func(p *cmtPage) {
		for i := range p.Blocks {
			if d := &p.Blocks[i]; d.Header.Height == root.Height {
				d.Header.LastResultsHash = bytes.Repeat([]byte{7}, 32)
				d.Commit = c.sign(&d.Header, set(c.after[root.Height-2]))
			}
		}
	}}
	honest := &source{c: c}
	l := c.ledger()
	p := c.pinned(t, l, root, c.now, liar, honest)
	var logged bytes.Buffer
	p.SetLog(slog.New(slog.NewTextHandler(&logged, nil)))
	if _, err := c.fresh(t, p, c.top); err != nil {
		t.Fatalf("a signed conflict from one source and the trusted block from another: %v", err)
	}
	standing(t, p, Trusted, nil)
	if p.Conflicts() != 1 || !strings.Contains(logged.String(), "another block at the trusted height") {
		t.Fatalf("the ignored conflict: %d, log %q", p.Conflicts(), logged.String())
	}
	if len(liar.asked) == 0 || len(honest.asked) == 0 {
		t.Fatalf("asked %v and %v", liar.asked, honest.asked)
	}
	c.same(t, l)

	l = c.ledger()
	p = c.pinned(t, l, root, c.now, liar, &source{c: c, err: errors.New("down")})
	if _, err := c.fresh(t, p, c.top); err == nil || Fatal(err) || !errors.Is(err, ErrPending) {
		t.Fatalf("a signed conflict and an unreachable source: %v", err)
	}
	standing(t, p, Pending, nil)
	untouched(t, l)

	p = c.pinned(t, l, root, c.now, liar, liar)
	if _, err := c.fresh(t, p, c.top); !errors.Is(err, ErrRoot) || p.Conflicts() != 2 {
		t.Fatalf("a signed conflict from every source: %v after %d", err, p.Conflicts())
	}
	standing(t, p, Refused, ErrRoot)
	untouched(t, l)
}

func TestPinnedReopenAtABlockWithTransactions(t *testing.T) {
	c := busyChain(t)
	at := int64(20)
	if len(c.txs[at]) == 0 {
		t.Fatal("the chain changed")
	}
	dir := t.TempDir()
	l := c.ledgerIn(dir)
	if _, err := c.fresh(t, c.pinned(t, l, c.trust(13), c.now, &source{c: c}), at); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil || l.Height() != uint64(at) {
		t.Fatalf("reopened at %d: %v", l.Height(), err)
	}
	s := &source{c: c}
	p := c.pinned(t, l, c.trust(at), c.at(at), s)
	if h, err := c.fresh(t, p, at); err != nil || h.Height != uint64(at) || h.Time != uint64(c.headers[at].Time.Unix()) || s.calls != 0 {
		t.Fatalf("the honest answer at the trusted head after a reopen: %+v %v after %d calls", h, err, s.calls)
	}
	other := c.headers[at]
	other.LastResultsHash = bytes.Repeat([]byte{5}, 32)
	commit := c.sign(&other, set(c.after[at-2]))
	s.edit = func(p *cmtPage) {
		for i := range p.Blocks {
			if d := &p.Blocks[i]; d.Header.Height == at {
				d.Header, d.Commit = other, commit
			}
		}
	}
	bh, err := cmtblock.Header(&other)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := bh.Hash()
	if _, err := p.Head(ctx, uint64(at), hash); !errors.Is(err, ErrBlock) || Fatal(err) || s.calls != 0 {
		t.Fatalf("a signed conflicting block at a height with transactions: %v after %d calls", err, s.calls)
	}
	standing(t, p, Trusted, nil)
	if h, err := c.fresh(t, p, at); err != nil || h.Height != uint64(at) || s.calls != 0 {
		t.Fatalf("the honest answer after the conflicting one: %+v %v after %d calls", h, err, s.calls)
	}
}
