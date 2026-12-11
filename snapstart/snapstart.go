package snapstart

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/crn4/writ/block"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

type Checked struct {
	File   []byte
	Height uint64
	At     *Delivered
	Next   *Delivered
	Result *snapshot.Result
}

func Fetch(ctx context.Context, s Source, g *genesis.Genesis, below, max uint64, threads int) (*Checked, error) {
	canon, err := genesis.Marshal(g)
	if err != nil {
		return nil, err
	}
	file, h, err := Download(ctx, s, below, max)
	if err != nil {
		return nil, err
	}
	at, next, err := Headers(ctx, s, int64(h))
	if err != nil {
		return nil, err
	}
	res, err := Check(file, h, at, next, sha256.Sum256(canon), []byte(g.ChainID), threads)
	if err != nil {
		return nil, err
	}
	return &Checked{File: file, Height: h, At: at, Next: next, Result: res}, nil
}

func Download(ctx context.Context, s Source, below, max uint64) ([]byte, uint64, error) {
	first, err := s.Piece(ctx, below, 0, 0)
	if err != nil {
		return nil, 0, err
	}
	if first.Height >= below {
		return nil, 0, ErrSource
	}
	if first.Size > max {
		return nil, 0, ErrLarge
	}
	file := make([]byte, 0, len(first.Data))
	file = append(file, first.Data...)
	for uint64(len(file)) < first.Size {
		p, err := s.Piece(ctx, below, first.Height, uint64(len(file)))
		if err != nil {
			return nil, 0, err
		}
		if p.Height != first.Height || p.Size != first.Size || uint64(len(file)+len(p.Data)) > first.Size {
			return nil, 0, ErrSource
		}
		file = append(file, p.Data...)
	}
	return file, first.Height, nil
}

func Headers(ctx context.Context, s Through, h int64) (*Delivered, *Delivered, error) {
	var out [2]*Delivered
	for i := range out {
		to := h + int64(i)
		p, err := s.Through(ctx, to-1, to)
		if err != nil {
			return nil, nil, err
		}
		if p.Last != to || len(p.Blocks) == 0 || p.Blocks[len(p.Blocks)-1].Header.Height != to {
			return nil, nil, ErrSource
		}
		out[i] = &p.Blocks[len(p.Blocks)-1]
	}
	return out[0], out[1], nil
}

func Check(file []byte, h uint64, at, next *Delivered, origin [sha256.Size]byte, chainID []byte, threads int) (*snapshot.Result, error) {
	if len(next.Header.AppHash) != sha256.Size {
		return nil, ErrSnapshotHead
	}
	p := snapshot.DefaultParams()
	p.VerifyThreads = threads
	res, err := snapshot.Verify(file, &snapshot.Trust{OriginGenesis: origin, ChainID: chainID, Height: h,
		Time: uint64(at.Header.Time.Seconds), AppHash: [32]byte(next.Header.AppHash), HasAppHash: true}, &p)
	if err != nil {
		return nil, err
	}
	if err := Bound(res, at, next, chainID); err != nil {
		return nil, err
	}
	return res, nil
}

func Bound(res *snapshot.Result, at, next *Delivered, chainID []byte) error {
	hash, ok := at.Header.Hash()
	if !ok || !bytes.Equal(next.Header.LastBlock.Hash, hash[:]) {
		return ErrSnapshotHead
	}
	var keys [][block.KeySize]byte
	for c := res.AnchorsPrev.Cursor(); c.Next(); {
		keys = append(keys, c.Anchor().Validator)
	}
	prev, err := block.NewValidators(keys)
	if err != nil {
		return err
	}
	if _, err := block.VerifySigned(chainID, &next.Header, &next.Commit, prev); err != nil {
		return fmt.Errorf("%w: %w", ErrSnapshotHead, err)
	}
	after, _, ok := ValidatorSet(res.State.Control().Anchors)
	if !ok || !after.Names(next.Header.NextValidators) {
		return ErrSnapshotHead
	}
	return nil
}

func ValidatorSet(anchors []state.Anchor) (*block.Validators, [][block.KeySize]byte, bool) {
	keys := make([][block.KeySize]byte, len(anchors))
	for i := range anchors {
		keys[i] = anchors[i].Validator
	}
	set, err := block.NewValidators(keys)
	return set, keys, err == nil
}
