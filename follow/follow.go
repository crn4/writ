package follow

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/crn4/writ/block"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/snapstart"
	"github.com/crn4/writ/state"
)

var (
	ErrBlock    = errors.New("follow: no source gave the blocks up to the verified head")
	ErrDiverged = errors.New("follow: the state differs from the verified chain")
	ErrUpgrade  = errors.New("follow: the chain runs rules this release does not implement; update writ")
	ErrSource   = snapstart.ErrSource
	ErrWithheld = errors.New("follow: the source's blocks skip a block that changes the state")
	ErrConflict = errors.New("follow: the anchors signed conflicting headers")
	ErrExpired  = errors.New("follow: the trusted header is older than the trusting period")
	ErrAhead    = error(sourceError("follow: a block ahead of the node's clock"))
	ErrStranded = errors.New("follow: the node cannot reach its trusted block from its ledger; it stops so that the next start takes a snapshot below the trusted block")
)

type sourceError string

func (e sourceError) Error() string { return string(e) }

func (sourceError) Unwrap() error { return ErrSource }

type Delivered = snapstart.Delivered

type Page = snapstart.Page

type replay struct {
	l       *ledger.Ledger
	catch   *ledger.Ledger
	now     func() time.Time
	live    func() bool
	since   uint64
	trust   time.Duration
	drift   time.Duration
	chainID []byte
	sets    [2]validatorCache
	head    *block.Validators
}

func first(n int) int {
	if n < 2 {
		return 0
	}
	return rand.IntN(n)
}

func Fatal(err error) bool {
	return errors.Is(err, ErrDiverged) || errors.Is(err, ErrUpgrade) || errors.Is(err, ledger.ErrBroken) || errors.Is(err, ErrConflict) || errors.Is(err, ErrExpired) ||
		errors.Is(err, ErrRoot) || errors.Is(err, ErrOld) || errors.Is(err, ErrStranded)
}

func Holds(err error) bool {
	switch {
	case errors.Is(err, ErrStranded), errors.Is(err, ErrExpired), errors.Is(err, ErrRoot):
		return false
	}
	return errors.Is(err, ErrUpgrade)
}

func (f *replay) ahead(t block.Time) error {
	if f.since == 0 {
		if t.After(timeOf(f.now().Add(f.drift))) {
			return ErrAhead
		}
		return nil
	}
	if t.After(timeOf(time.Unix(int64(f.since), 0).Add(f.trust + f.drift))) {
		return ErrOld
	}
	return nil
}

func (f *replay) tick(l *ledger.Ledger, top *block.Header) error {
	t := top.Time.Seconds
	if t <= 0 || uint64(t) < l.Time() {
		return ErrDiverged
	}
	err := l.Tick(uint64(top.Height), uint64(t))
	if errors.Is(err, fold.ErrUpgrade) {
		return ErrUpgrade
	}
	return err
}

func (f *replay) apply(l *ledger.Ledger, blocks []Delivered, top *block.Header, topHash *[block.HashSize]byte, last int64) (int, block.Time, error) {
	n := 0
	var prev block.Time
	err := l.Batch(func() error {
		for i := range blocks {
			d := &blocks[i]
			if err := f.check(l, d, top, topHash, last, prev); err != nil {
				return err
			}
			prev = d.Header.Time
			if err := l.ApplyAt(uint64(d.Header.Height), d.Txs, uint64(d.Header.Time.Seconds)); err != nil {
				if errors.Is(err, ledger.ErrBroken) {
					return err
				}
				if errors.Is(err, fold.ErrUpgrade) {
					return ErrUpgrade
				}
				return fmt.Errorf("%w: %w", ErrDiverged, err)
			}
			n++
		}
		return nil
	})
	return n, prev, err
}

func (f *replay) check(l *ledger.Ledger, d *Delivered, top *block.Header, topHash *[block.HashSize]byte, last int64, prev block.Time) error {
	h, c := &d.Header, &d.Commit
	k := h.Height
	if k <= int64(l.Height()) || k > last {
		return ErrSource
	}
	vals, ok := f.validators(l, k-2)
	if !ok {
		return ErrSource
	}
	hash, err := block.VerifySigned(f.chainID, h, c, vals)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrSource, err)
	}
	if k == top.Height {
		f.head = vals
	}
	next, ok := f.validators(l, k-1)
	if !ok || !next.Names(h.NextValidators) {
		return ErrSource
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
	if err := f.ahead(h.Time); err != nil {
		return err
	}
	if own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {
		return ErrWithheld
	}
	return nil
}

type validatorCache struct {
	keys [][block.KeySize]byte
	set  *block.Validators
}

func (f *replay) validators(l *ledger.Ledger, after int64) (*block.Validators, bool) {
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
	return snapstart.ValidatorSet(anchors)
}
