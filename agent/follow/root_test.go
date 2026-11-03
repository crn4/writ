package follow

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cometbft/cometbft/light"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/ledger"
)

const drift = 30 * time.Second

func (c *testChain) signed(h int64) *types.SignedHeader {
	hdr := c.headers[h]
	return &types.SignedHeader{Header: &hdr, Commit: c.commits[h]}
}

func TestRoot(t *testing.T) {
	c := newTestChain(t, 7)
	foreign := newTestChain(t, 4)
	c.next(c.grant())
	c.next(c.grant())
	c.quiet(2)
	at := c.headers[1].Time
	for _, tc := range []struct {
		name   string
		ledger func() *ledger.Ledger
		header func() *types.SignedHeader
		now    time.Time
		want   error
	}{
		{"the first block", c.ledger, func() *types.SignedHeader { return c.signed(1) }, at, nil},
		{"the next block after the ledger", func() *ledger.Ledger {
			l := c.ledger()
			if err := l.ApplyAt(1, c.txs[1], uint64(at.Unix())); err != nil {
				t.Fatal(err)
			}
			return l
		}, func() *types.SignedHeader { return c.signed(2) }, c.headers[2].Time, nil},
		{"a block past the next", c.ledger, func() *types.SignedHeader { return c.signed(2) }, at, ErrSource},
		{"no commit", c.ledger, func() *types.SignedHeader { return &types.SignedHeader{Header: &c.headers[1]} }, at, ErrSource},
		{"nothing", c.ledger, func() *types.SignedHeader { return nil }, at, ErrSource},
		{"the commit of another block", c.ledger, func() *types.SignedHeader {
			return &types.SignedHeader{Header: &c.headers[1], Commit: c.commits[2]}
		}, at, ErrSource},
		{"signed by another chain's anchors", c.ledger, func() *types.SignedHeader {
			hdr := c.headers[1]
			return &types.SignedHeader{Header: &hdr, Commit: foreign.sign(&hdr, set(foreign.after[0]))}
		}, at, ErrSource},
		{"a header naming another anchor set", c.ledger, func() *types.SignedHeader {
			hdr := c.headers[1]
			hdr.ValidatorsHash = set(foreign.after[0]).Hash()
			return &types.SignedHeader{Header: &hdr, Commit: c.sign(&hdr, set(c.after[0]))}
		}, at, ErrSource},
		{"a header naming another next set", c.ledger, func() *types.SignedHeader {
			hdr := c.headers[1]
			hdr.NextValidatorsHash = set(foreign.after[0]).Hash()
			return &types.SignedHeader{Header: &hdr, Commit: c.sign(&hdr, set(c.after[0]))}
		}, at, ErrSource},
		{"another chain id", c.ledger, func() *types.SignedHeader {
			hdr := c.headers[1]
			hdr.ChainID = "writ-other"
			return &types.SignedHeader{Header: &hdr, Commit: c.sign(&hdr, set(c.after[0]))}
		}, at, ErrSource},
		{"a commit for another header at the height", c.ledger, func() *types.SignedHeader {
			other := c.headers[1]
			other.LastResultsHash = make([]byte, 32)
			other.LastResultsHash[0] = 1
			hdr := c.headers[1]
			return &types.SignedHeader{Header: &hdr, Commit: c.sign(&other, set(c.after[0]))}
		}, at, ErrSource},
		{"another state, unsigned", c.ledger, func() *types.SignedHeader {
			hdr := c.headers[1]
			hdr.AppHash = make([]byte, 32)
			return &types.SignedHeader{Header: &hdr, Commit: c.commits[1]}
		}, at, ErrSource},
		{"a ledger older than the trusting period", c.ledger, func() *types.SignedHeader {
			hdr := c.headers[1]
			hdr.Time = at.Add(2 * trust)
			return &types.SignedHeader{Header: &hdr, Commit: c.sign(&hdr, set(c.after[0]))}
		}, at.Add(2 * trust), ErrOld},
		{"another state", c.ledger, func() *types.SignedHeader {
			hdr := c.headers[1]
			hdr.AppHash = make([]byte, 32)
			return &types.SignedHeader{Header: &hdr, Commit: c.sign(&hdr, set(c.after[0]))}
		}, at, ErrDiverged},
		{"a time before the ledger's", func() *ledger.Ledger {
			l := c.ledger()
			if err := l.ApplyAt(1, c.txs[1], uint64(c.headers[2].Time.Unix())+1); err != nil {
				t.Fatal(err)
			}
			return l
		}, func() *types.SignedHeader { return c.signed(2) }, c.headers[2].Time, ErrSource},
		{"a time ahead of the clock", c.ledger, func() *types.SignedHeader { return c.signed(1) }, at.Add(-drift - time.Second), ErrSource},
		{"a time within the drift", c.ledger, func() *types.SignedHeader { return c.signed(1) }, at.Add(-drift), nil},
		{"older than the trusting period", c.ledger, func() *types.SignedHeader { return c.signed(1) }, at.Add(trust), ErrOld},
		{"just within the trusting period", c.ledger, func() *types.SignedHeader { return c.signed(1) }, at.Add(trust - time.Second), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Root(tc.ledger(), tc.header(), tc.now, trust, drift); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
		})
	}
}

type heads struct {
	c     *testChain
	err   error
	calls int
}

func (h *heads) Latest(ctx context.Context, now time.Time) (*types.LightBlock, error) {
	h.calls++
	if h.err != nil {
		return nil, h.err
	}
	return h.c.Latest(ctx, now)
}

func TestUntil(t *testing.T) {
	c := busyChain(t)
	l := c.ledger()
	f := New(l, &heads{c: c}, []Source{&source{c: c, max: 2}}, c.now, trust)
	top, err := f.Until(ctx, c.top, time.Second, time.Millisecond)
	if err != nil || top.Height != c.top {
		t.Fatalf("to the head over pages: %v %v", top, err)
	}
	c.same(t, l)
	h := &heads{c: c}
	f = New(l, h, []Source{&source{c: c}}, c.now, trust)
	start := time.Now()
	if _, err := f.Until(ctx, c.top+1, 50*time.Millisecond, 5*time.Millisecond); !errors.Is(err, ErrBlock) || h.calls < 2 {
		t.Fatalf("a block that never comes: %v after %d asks", err, h.calls)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("waited %v", d)
	}
	if h.calls > 20 {
		t.Fatalf("%d asks in 50 ms with a poll of 5 ms", h.calls)
	}
	l = c.ledger()
	f = New(l, &heads{c: c}, []Source{&source{c: c}}, c.now, trust)
	if _, err := f.Until(ctx, c.top+1000, 20*time.Millisecond, 5*time.Millisecond); !errors.Is(err, ErrBlock) {
		t.Fatalf("a claimed block far above the head: %v", err)
	}
	c.same(t, l)
	h = &heads{c: c, err: errors.New("no anchor answered")}
	f = New(l, h, []Source{&source{c: c}}, c.now, trust)
	if _, err := f.Until(ctx, 0, 50*time.Millisecond, 5*time.Millisecond); err == nil || err.Error() != "no anchor answered" || h.calls < 2 {
		t.Fatalf("unreachable heads: %v after %d asks", err, h.calls)
	}
	h = &heads{c: c, err: light.ErrLightClientAttack}
	f = New(l, h, []Source{&source{c: c}}, c.now, trust)
	start = time.Now()
	if _, err := f.Until(ctx, 0, 10*time.Second, time.Millisecond); !Fatal(err) || h.calls != 1 || time.Since(start) > time.Second {
		t.Fatalf("an attack is not waited out: %v after %d asks", err, h.calls)
	}
	l = c.ledger()
	f = New(l, &heads{c: c}, []Source{&source{c: c, err: errors.New("down")}}, c.now, trust)
	if _, err := f.Until(ctx, 0, time.Second, time.Millisecond); err == nil || l.Height() != 0 {
		t.Fatalf("no blocks: %v at %d", err, l.Height())
	}
}

func TestConflicting(t *testing.T) {
	c := newTestChain(t, 4)
	c.next(c.grant())
	c.quiet(1)
	vals := set(c.after[0])
	block := func(hdr types.Header, commit *types.Commit) *types.LightBlock {
		return &types.LightBlock{SignedHeader: &types.SignedHeader{Header: &hdr, Commit: commit}, ValidatorSet: vals}
	}
	honest := block(c.headers[1], c.commits[1])
	other := c.headers[1]
	other.AppHash = make([]byte, 32)
	signedBy := func(n int) *types.Commit {
		commit := c.sign(&other, vals)
		for i := n; i < len(commit.Signatures); i++ {
			commit.Signatures[i] = types.NewCommitSigAbsent()
		}
		return commit
	}
	unsigned := c.commits[1].Clone()
	unsigned.BlockID.Hash = other.Hash()
	trust := honest.Hash()
	for _, tc := range []struct {
		name   string
		blocks []*types.LightBlock
		liars  []int
		want   error
	}{
		{"all honest", []*types.LightBlock{honest, honest, nil, honest}, nil, nil},
		{"another header without its set's signatures", []*types.LightBlock{honest, block(other, unsigned), honest, nil}, []int{1}, nil},
		{"another header signed by a third", []*types.LightBlock{honest, honest, block(other, signedBy(1)), honest}, []int{2}, nil},
		{"another header signed by more than a third", []*types.LightBlock{honest, block(other, signedBy(2)), honest, honest}, nil, light.ErrLightClientAttack},
		{"no anchor gives the trusted header", []*types.LightBlock{nil, block(other, unsigned), nil, nil}, nil, ErrNoTrusted},
		{"another height", []*types.LightBlock{honest, block(c.headers[2], c.commits[2]), honest, honest}, []int{1}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			liars, err := conflicting(chainID, trust, tc.blocks)
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) || !slices.Equal(liars, tc.liars) {
				t.Fatalf("%v %v, want %v %v", liars, err, tc.liars, tc.want)
			}
		})
	}
}
