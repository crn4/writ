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
	var p Partial
	return Resume(ctx, s, 0, below, max, &p)
}

type Partial struct {
	Source int
	Height uint64
	Size   uint64
	Data   []byte
}

func Resume(ctx context.Context, s Source, source int, below, max uint64, p *Partial) ([]byte, uint64, error) {
	var height, off uint64
	if p.Source == source && p.Size > 0 {
		height, off = p.Height, uint64(len(p.Data))
	}
	for {
		if p.Size > 0 && off == p.Size {
			file, h := p.Data, p.Height
			*p = Partial{}
			return file, h, nil
		}
		piece, err := s.Piece(ctx, below, height, off)
		if len(piece.Data) > 0 {
			if terr := p.take(source, piece, height, off, below, max); terr != nil {
				*p = Partial{}
				return nil, 0, terr
			}
			height, off = p.Height, uint64(len(p.Data))
		} else if err == nil {
			err = ErrSource
		}
		if err != nil {
			return nil, 0, err
		}
	}
}

func (p *Partial) take(source int, piece Piece, height, off, below, max uint64) error {
	if off == 0 {
		if piece.Height >= below {
			return ErrSource
		}
		if piece.Size > max {
			return ErrLarge
		}
		if uint64(len(piece.Data)) > piece.Size {
			return ErrSource
		}
		*p = Partial{Source: source, Height: piece.Height, Size: piece.Size, Data: append(make([]byte, 0, len(piece.Data)), piece.Data...)}
		return nil
	}
	if piece.Height != height || piece.Size != p.Size || off+uint64(len(piece.Data)) > p.Size {
		return ErrSource
	}
	p.Data = append(p.Data, piece.Data...)
	return nil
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
