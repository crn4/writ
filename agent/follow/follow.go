package follow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/cometbft/cometbft/light"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/ledger"
)

var (
	ErrBlock    = errors.New("follow: no source gave a block or header matching the verified hash")
	ErrDiverged = errors.New("follow: the state differs from the verified chain")
)

type Headers interface {
	Latest(ctx context.Context, now time.Time) (*types.LightBlock, error)
}

type Source interface {
	Block(ctx context.Context, height int64) (*types.Block, error)
	Header(ctx context.Context, height int64) (*types.Header, error)
}

type Follower struct {
	l       *ledger.Ledger
	headers Headers
	sources []Source
	next    int
	now     func() time.Time
	base    int64
	hashes  [][32]byte
	wFrom   int64
	wCur    *types.Header
	wHashes [][32]byte
}

func New(l *ledger.Ledger, headers Headers, sources []Source, now func() time.Time) *Follower {
	return &Follower{l: l, headers: headers, sources: sources, now: now}
}

func (f *Follower) Ledger() *ledger.Ledger { return f.l }

func Fatal(err error) bool {
	var expired light.ErrOldHeaderExpired
	return errors.Is(err, ErrDiverged) || errors.Is(err, ledger.ErrBroken) || errors.Is(err, light.ErrLightClientAttack) ||
		errors.As(err, &expired)
}

func (f *Follower) known(h int64) ([32]byte, bool) {
	if h <= f.base || h > f.base+int64(len(f.hashes)) {
		return [32]byte{}, false
	}
	return f.hashes[h-f.base-1], true
}

func (f *Follower) Step(ctx context.Context) (bool, error) {
	h := int64(f.l.Height()) + 1
	if _, ok := f.known(h); !ok {
		if f.wCur == nil || f.wFrom != h {
			top, err := f.headers.Latest(ctx, f.now())
			if err != nil {
				return false, err
			}
			if top.Height < h {
				return false, nil
			}
			f.wFrom, f.wCur, f.wHashes = h, top.Header, make([][32]byte, top.Height-h+1)
			copy(f.wHashes[len(f.wHashes)-1][:], top.Hash())
		}
		if err := f.walk(ctx); err != nil {
			return false, err
		}
	}
	want, _ := f.known(h)
	b, err := f.fetch(ctx, h, want)
	if err != nil {
		return false, err
	}
	before := f.l.State().AppHash()
	if !bytes.Equal(b.AppHash, before[:]) {
		return false, ErrDiverged
	}
	if b.Time.Unix() <= 0 {
		return false, ErrDiverged
	}
	if err := f.l.Apply(b.Txs.ToSliceOfBytes(), uint64(b.Time.Unix())); err != nil {
		if errors.Is(err, ledger.ErrBroken) {
			return false, err
		}
		return false, fmt.Errorf("%w: %w", ErrDiverged, err)
	}
	return true, nil
}

func (f *Follower) walk(ctx context.Context) error {
	for k := f.wCur.Height - 1; k >= f.wFrom; k-- {
		hdr, err := f.header(ctx, k, f.wCur)
		if err != nil {
			return err
		}
		copy(f.wHashes[k-f.wFrom][:], f.wCur.LastBlockID.Hash)
		f.wCur = hdr
	}
	f.base, f.hashes = f.wFrom-1, f.wHashes
	f.wCur, f.wHashes = nil, nil
	return nil
}

func (f *Follower) header(ctx context.Context, k int64, next *types.Header) (*types.Header, error) {
	for range f.sources {
		s := f.sources[f.next]
		hdr, err := s.Header(ctx, k)
		if err == nil && hdr != nil && hdr.Height == k && bytes.Equal(hdr.Hash(), next.LastBlockID.Hash) {
			return hdr, nil
		}
		f.next = (f.next + 1) % len(f.sources)
	}
	return nil, ErrBlock
}

func (f *Follower) fetch(ctx context.Context, h int64, hash [32]byte) (*types.Block, error) {
	for range f.sources {
		s := f.sources[f.next]
		b, err := s.Block(ctx, h)
		if err == nil && b != nil && b.Height == h && b.ValidateBasic() == nil && bytes.Equal(b.Data.Txs.Hash(), b.DataHash) &&
			bytes.Equal(b.Hash(), hash[:]) {
			return b, nil
		}
		f.next = (f.next + 1) % len(f.sources)
	}
	return nil, ErrBlock
}
