package follow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/cometbft/cometbft/light"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/state"
)

var (
	ErrBlock    = errors.New("follow: no source gave the blocks up to the verified head")
	ErrDiverged = errors.New("follow: the state differs from the verified chain")
	ErrSource   = errors.New("follow: the source's blocks do not verify")
	ErrWithheld = errors.New("follow: the source's blocks skip a block that changes the state")
)

var emptyData = block.DataHash(nil)

type Headers interface {
	Latest(ctx context.Context, now time.Time) (*types.LightBlock, error)
}

type Delivered = block.Record

type Page struct {
	Last   int64
	Blocks []Delivered
}

type Source interface {
	Blocks(ctx context.Context, from, to int64) (Page, error)
}

type Follower struct {
	l       *ledger.Ledger
	catch   *ledger.Ledger
	headers Headers
	sources []Source
	next    int
	refused []bool
	now     func() time.Time
	trust   time.Duration
	chainID []byte
	sets    [2]validatorCache
}

func New(l *ledger.Ledger, headers Headers, sources []Source, now func() time.Time, trust time.Duration) *Follower {
	return &Follower{l: l, headers: headers, sources: sources, next: first(len(sources)), refused: make([]bool, len(sources)), now: now, trust: trust,
		chainID: bytes.Clone(l.State().Control().ChainID)}
}

func first(n int) int {
	if n < 2 {
		return 0
	}
	return rand.IntN(n)
}

func (f *Follower) Ledger() *ledger.Ledger { return f.l }

func Fatal(err error) bool {
	var expired light.ErrOldHeaderExpired
	return errors.Is(err, ErrDiverged) || errors.Is(err, ledger.ErrBroken) || errors.Is(err, light.ErrLightClientAttack) ||
		errors.As(err, &expired)
}

func (f *Follower) Step(ctx context.Context) (bool, error) {
	top, err := f.headers.Latest(ctx, f.now())
	if err != nil {
		return false, err
	}
	h, err := Header(top.Header)
	if err != nil {
		return false, err
	}
	return f.Reach(ctx, &h)
}

func Header(h *types.Header) (block.Header, error) {
	out, err := cmtblock.Header(h)
	if err != nil {
		return block.Header{}, fmt.Errorf("%w: %w", ErrSource, err)
	}
	return out, nil
}

func (f *Follower) Settle(top *block.Header) error {
	if top.Height <= int64(f.l.Height()) || !settled(f.l, top) {
		return nil
	}
	return f.tick(f.l, top)
}

func (f *Follower) Reach(ctx context.Context, top *block.Header) (bool, error) {
	if top.Height <= int64(f.writer().Height()) {
		return f.promote(top)
	}
	if f.catch == nil && settled(f.l, top) {
		return true, f.tick(f.l, top)
	}
	if f.catch == nil && f.now().Sub(time.Unix(int64(f.l.Time()), 0)) > f.trust {
		c, err := f.l.CatchUp()
		if err != nil {
			return false, err
		}
		f.catch = c
	}
	w := f.writer()
	if settled(w, top) {
		if err := f.tick(w, top); err != nil {
			return false, err
		}
		_, err := f.promote(top)
		return true, err
	}
	catching := f.catch != nil
	for range f.sources {
		i := f.next
		n, err := f.page(ctx, f.sources[i], w, top)
		if err == nil {
			if !catching {
				clear(f.refused)
			}
			_, err := f.promote(top)
			return true, err
		}
		if Fatal(err) && !(catching && errors.Is(err, ErrDiverged)) {
			return false, err
		}
		f.next = (f.next + 1) % len(f.sources)
		if catching && (errors.Is(err, ErrWithheld) || errors.Is(err, ErrDiverged)) {
			c := f.catch
			f.catch, n = nil, 0
			if derr := c.Discard(); derr != nil {
				return false, derr
			}
			if errors.Is(err, ErrDiverged) {
				err = fmt.Errorf("%w: %v", ErrWithheld, err)
			}
		}
		if n > 0 {
			clear(f.refused)
		}
		if errors.Is(err, ErrWithheld) {
			f.refused[i] = true
			if !slices.Contains(f.refused, false) {
				clear(f.refused)
				return false, fmt.Errorf("%w: %w", ErrDiverged, err)
			}
		}
		if n > 0 || catching {
			return n > 0, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return false, ErrBlock
}

func (f *Follower) writer() *ledger.Ledger {
	if f.catch != nil {
		return f.catch
	}
	return f.l
}

func (f *Follower) promote(top *block.Header) (bool, error) {
	if f.catch == nil || int64(f.catch.Height()) < top.Height {
		return false, nil
	}
	if err := f.l.Promote(f.catch); err != nil {
		return false, err
	}
	f.catch = nil
	clear(f.refused)
	return true, nil
}

func settled(l *ledger.Ledger, top *block.Header) bool {
	h := l.State().AppHash()
	return bytes.Equal(top.AppHash, h[:]) && bytes.Equal(top.Data, emptyData[:])
}

func (f *Follower) tick(l *ledger.Ledger, top *block.Header) error {
	t := top.Time.Seconds
	if t <= 0 || uint64(t) < l.Time() {
		return ErrDiverged
	}
	return l.Tick(uint64(top.Height), uint64(t))
}

func (f *Follower) page(ctx context.Context, s Source, l *ledger.Ledger, top *block.Header) (int, error) {
	p, err := s.Blocks(ctx, int64(l.Height()), top.Height)
	if err != nil {
		return 0, err
	}
	if p.Last > top.Height || p.Last <= int64(l.Height()) {
		return 0, ErrSource
	}
	topHash, ok := top.Hash()
	if !ok {
		return 0, ErrSource
	}
	n := 0
	var prev block.Time
	if err := l.Batch(func() error {
		for i := range p.Blocks {
			d := &p.Blocks[i]
			if err := f.check(l, d, top, &topHash, p.Last, prev); err != nil {
				return err
			}
			prev = d.Header.Time
			if err := l.ApplyAt(uint64(d.Header.Height), d.Txs, uint64(d.Header.Time.Seconds)); err != nil {
				if errors.Is(err, ledger.ErrBroken) {
					return err
				}
				return fmt.Errorf("%w: %w", ErrDiverged, err)
			}
			n++
		}
		return nil
	}); err != nil {
		return n, err
	}
	if p.Last < top.Height {
		if n == 0 {
			return 0, ErrSource
		}
		return n, nil
	}
	if int64(l.Height()) == top.Height {
		return n, nil
	}
	if !settled(l, top) {
		return n, ErrWithheld
	}
	if err := f.tick(l, top); err != nil {
		return n, err
	}
	return n + 1, nil
}

func (f *Follower) check(l *ledger.Ledger, d *Delivered, top *block.Header, topHash *[block.HashSize]byte, last int64, prev block.Time) error {
	h, c := &d.Header, &d.Commit
	k := h.Height
	if k <= int64(l.Height()) || k > last {
		return ErrSource
	}
	hash, err := block.CheckSigned(f.chainID, h, c)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSource, err)
	}
	if data := block.DataHash(d.Txs); !bytes.Equal(data[:], h.Data) {
		return ErrSource
	}
	if k == top.Height && hash != *topHash {
		return ErrSource
	}
	t := h.Time.Seconds
	if t <= 0 || uint64(t) < l.Time() || !prev.IsZero() && !h.Time.After(prev) || h.Time.After(top.Time) {
		return ErrSource
	}
	if own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {
		return ErrWithheld
	}
	vals, ok := f.validators(l, k-2)
	if !ok {
		return ErrSource
	}
	if _, err := block.VerifySigned(f.chainID, h, c, vals); err != nil {
		return fmt.Errorf("%w: %w", ErrSource, err)
	}
	next, ok := f.validators(l, k-1)
	if !ok || !next.Names(h.NextValidators) {
		return ErrSource
	}
	return nil
}

type validatorCache struct {
	keys [][block.KeySize]byte
	set  *block.Validators
}

func (f *Follower) validators(l *ledger.Ledger, after int64) (*block.Validators, bool) {
	anchors, ok := anchorsAfter(l, after)
	if !ok {
		return nil, false
	}
	for i := range f.sets {
		if c := &f.sets[i]; c.set != nil && sameKeys(c.keys, anchors) {
			f.sets[0], f.sets[i] = f.sets[i], f.sets[0]
			return f.sets[0].set, true
		}
	}
	set, keys, ok := validatorSet(anchors)
	if !ok {
		return nil, false
	}
	f.sets[1], f.sets[0] = f.sets[0], validatorCache{keys: keys, set: set}
	return set, true
}

func anchorsAfter(l *ledger.Ledger, after int64) ([]state.Anchor, bool) {
	anchors, ok := l.AnchorsAfter(uint64(max(after, 0)))
	return anchors, ok && len(anchors) > 0
}

func validators(l *ledger.Ledger, after int64) (*block.Validators, bool) {
	anchors, ok := anchorsAfter(l, after)
	if !ok {
		return nil, false
	}
	set, _, ok := validatorSet(anchors)
	return set, ok
}

func sameKeys(keys [][block.KeySize]byte, anchors []state.Anchor) bool {
	if len(keys) != len(anchors) {
		return false
	}
	for i := range anchors {
		if keys[i] != anchors[i].Validator {
			return false
		}
	}
	return true
}

func validatorSet(anchors []state.Anchor) (*block.Validators, [][block.KeySize]byte, bool) {
	keys := make([][block.KeySize]byte, len(anchors))
	for i := range anchors {
		keys[i] = anchors[i].Validator
	}
	set, err := block.NewValidators(keys)
	return set, keys, err == nil
}
