package follow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/light"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/state"
)

var (
	ErrBlock    = errors.New("follow: no source gave the blocks up to the verified head")
	ErrDiverged = errors.New("follow: the state differs from the verified chain")
	ErrSource   = errors.New("follow: the source's blocks do not verify")
	ErrWithheld = errors.New("follow: the source's blocks skip a block that changes the state")
)

var emptyData = types.Txs{}.Hash()

type Headers interface {
	Latest(ctx context.Context, now time.Time) (*types.LightBlock, error)
}

type Delivered struct {
	Header types.Header
	Commit *types.Commit
	Txs    [][]byte
}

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
	chainID string
}

func New(l *ledger.Ledger, headers Headers, sources []Source, now func() time.Time, trust time.Duration) *Follower {
	return &Follower{l: l, headers: headers, sources: sources, refused: make([]bool, len(sources)), now: now, trust: trust,
		chainID: string(l.State().Control().ChainID)}
}

func (f *Follower) Ledger() *ledger.Ledger { return f.l }

func Fatal(err error) bool {
	var expired light.ErrOldHeaderExpired
	var conflict light.ErrConflictingHeaders
	var priorities light.ErrProposerPrioritiesDiverge
	return errors.Is(err, ErrDiverged) || errors.Is(err, ledger.ErrBroken) || errors.Is(err, light.ErrLightClientAttack) ||
		errors.As(err, &expired) || errors.As(err, &conflict) || errors.As(err, &priorities)
}

func (f *Follower) Step(ctx context.Context) (bool, error) {
	top, err := f.headers.Latest(ctx, f.now())
	if err != nil {
		return false, err
	}
	return f.Reach(ctx, top.Header)
}

func (f *Follower) Settle(top *types.Header) error {
	if top.Height <= int64(f.l.Height()) || !settled(f.l, top) {
		return nil
	}
	return f.tick(f.l, top)
}

func (f *Follower) Reach(ctx context.Context, top *types.Header) (bool, error) {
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

func (f *Follower) promote(top *types.Header) (bool, error) {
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

func settled(l *ledger.Ledger, top *types.Header) bool {
	h := l.State().AppHash()
	return bytes.Equal(top.AppHash, h[:]) && bytes.Equal(top.DataHash, emptyData)
}

func (f *Follower) tick(l *ledger.Ledger, top *types.Header) error {
	t := top.Time.Unix()
	if t <= 0 || uint64(t) < l.Time() {
		return ErrDiverged
	}
	return l.Tick(uint64(top.Height), uint64(t))
}

func (f *Follower) page(ctx context.Context, s Source, l *ledger.Ledger, top *types.Header) (int, error) {
	p, err := s.Blocks(ctx, int64(l.Height()), top.Height)
	if err != nil {
		return 0, err
	}
	if p.Last > top.Height || p.Last <= int64(l.Height()) {
		return 0, ErrSource
	}
	n := 0
	var prev time.Time
	if err := l.Batch(func() error {
		for i := range p.Blocks {
			d := &p.Blocks[i]
			if err := f.check(l, d, top, p.Last, prev); err != nil {
				return err
			}
			prev = d.Header.Time
			if err := l.ApplyAt(uint64(d.Header.Height), d.Txs, uint64(d.Header.Time.Unix())); err != nil {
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

func (f *Follower) check(l *ledger.Ledger, d *Delivered, top *types.Header, last int64, prev time.Time) error {
	h, c := &d.Header, d.Commit
	k := h.Height
	if k <= int64(l.Height()) || k > last || h.ChainID != f.chainID || h.ValidateBasic() != nil || c == nil ||
		c.ValidateBasic() != nil || !bytes.Equal(c.BlockID.Hash, h.Hash()) || !bytes.Equal(types.Txs(txs(d.Txs)).Hash(), h.DataHash) {
		return ErrSource
	}
	if k == top.Height && !bytes.Equal(h.Hash(), top.Hash()) {
		return ErrSource
	}
	t := h.Time.Unix()
	if t <= 0 || uint64(t) < l.Time() || !prev.IsZero() && !h.Time.After(prev) || h.Time.After(top.Time) {
		return ErrSource
	}
	if own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {
		return ErrWithheld
	}
	vals, ok := validators(l, k-2)
	if !ok || !bytes.Equal(h.ValidatorsHash, vals.Hash()) || vals.VerifyCommitLight(f.chainID, c.BlockID, k, c) != nil {
		return ErrSource
	}
	next, ok := validators(l, k-1)
	if !ok || !bytes.Equal(h.NextValidatorsHash, next.Hash()) {
		return ErrSource
	}
	return nil
}

func txs(raw [][]byte) []types.Tx {
	out := make([]types.Tx, len(raw))
	for i, b := range raw {
		out[i] = b
	}
	return out
}

func validators(l *ledger.Ledger, after int64) (*types.ValidatorSet, bool) {
	anchors, ok := l.AnchorsAfter(uint64(max(after, 0)))
	if !ok || len(anchors) == 0 {
		return nil, false
	}
	return validatorSet(anchors), true
}

func validatorSet(anchors []state.Anchor) *types.ValidatorSet {
	vs := make([]*types.Validator, len(anchors))
	for i := range anchors {
		vs[i] = types.NewValidator(ed25519.PubKey(bytes.Clone(anchors[i].Validator[:])), 1)
	}
	return types.NewValidatorSet(vs)
}
