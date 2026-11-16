package follow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/crn4/writ/block"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/snapshot"
)

var (
	ErrNoSnapshot   = errors.New("follow: no snapshot below the trusted block")
	ErrSnapshotGone = errors.New("follow: the snapshot is no longer served")
	ErrTried        = errors.New("follow: the last start from a snapshot did not finish; this start replays from the genesis")
	ErrSnapshotHead = errors.New("follow: the snapshot does not match the signed headers")
)

type Piece struct {
	Height uint64
	Size   uint64
	Data   []byte
}

type SnapshotSource interface {
	Through
	Piece(ctx context.Context, below, height, off uint64) (Piece, error)
}

type Boot struct {
	Dir     string
	Genesis *genesis.Genesis
	Root    Trust
	Sources []SnapshotSource
	Now     func() time.Time
	Trust   time.Duration
	Drift   time.Duration
	Max     uint64
	Threads int
}

func (b *Boot) staging() string { return b.Dir + ".new" }
func (b *Boot) marker() string  { return b.Dir + ".tried" }

func (b *Boot) Run(ctx context.Context) (uint64, error) {
	if _, err := os.Lstat(b.Dir); !errors.Is(err, os.ErrNotExist) {
		return 0, errors.Join(ledger.ErrExists, err)
	}
	if err := os.MkdirAll(filepath.Dir(b.Dir), 0o700); err != nil {
		return 0, err
	}
	if err := os.RemoveAll(b.staging()); err != nil {
		return 0, err
	}
	if _, err := os.Lstat(b.marker()); err == nil {
		return 0, errors.Join(ErrTried, os.Remove(b.marker()))
	}
	if b.Root.Height < 2 || len(b.Sources) == 0 {
		return 0, ErrNoSnapshot
	}
	canon, err := genesis.Marshal(b.Genesis)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(b.marker(), nil, 0o600); err != nil {
		return 0, err
	}
	sources := make([]Through, len(b.Sources))
	for i := range b.Sources {
		sources[i] = b.Sources[i]
	}
	var h uint64
	err = ErrNoSnapshot
	for _, s := range b.Sources {
		if h, err = b.from(ctx, s, sources, sha256.Sum256(canon)); err == nil {
			break
		}
		os.RemoveAll(b.staging())
		if ctx.Err() != nil || errors.Is(err, ErrUpgrade) {
			break
		}
	}
	return h, errors.Join(err, os.Remove(b.marker()))
}

func (b *Boot) from(ctx context.Context, s SnapshotSource, sources []Through, origin [sha256.Size]byte) (uint64, error) {
	file, h, err := b.download(ctx, s)
	if err != nil {
		return 0, err
	}
	at, next, err := headers(ctx, s, int64(h))
	if err != nil {
		return 0, err
	}
	if len(next.Header.AppHash) != sha256.Size {
		return 0, ErrSnapshotHead
	}
	p := snapshot.DefaultParams()
	p.VerifyThreads = b.Threads
	res, err := snapshot.Verify(file, &snapshot.Trust{OriginGenesis: origin, ChainID: []byte(b.Genesis.ChainID), Height: h,
		Time: uint64(at.Header.Time.Seconds), AppHash: [32]byte(next.Header.AppHash), HasAppHash: true}, &p)
	if err != nil {
		return 0, err
	}
	if err := bound(res, at, next, []byte(b.Genesis.ChainID)); err != nil {
		return 0, err
	}
	if err := ledger.InitSnapshot(b.staging(), file); err != nil {
		return 0, err
	}
	l, err := ledger.Open(b.staging(), fold.Ed25519P256{})
	if err != nil {
		return 0, err
	}
	pin, err := NewPinned(l, b.Root, sources, b.Now, b.Trust, b.Drift)
	if err != nil {
		return 0, err
	}
	if err := pin.trusted(ctx); err != nil {
		return 0, err
	}
	if int64(l.Height()) < b.Root.Height {
		return 0, ErrPending
	}
	return h, ledger.Install(b.staging(), b.Dir)
}

func (b *Boot) download(ctx context.Context, s SnapshotSource) ([]byte, uint64, error) {
	first, err := s.Piece(ctx, uint64(b.Root.Height), 0, 0)
	if err != nil {
		return nil, 0, err
	}
	if first.Height >= uint64(b.Root.Height) || first.Size > b.Max {
		return nil, 0, ErrSource
	}
	file := make([]byte, 0, first.Size)
	file = append(file, first.Data...)
	for uint64(len(file)) < first.Size {
		p, err := s.Piece(ctx, uint64(b.Root.Height), first.Height, uint64(len(file)))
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

func headers(ctx context.Context, s Through, h int64) (*Delivered, *Delivered, error) {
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

func bound(res *snapshot.Result, at, next *Delivered, chainID []byte) error {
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
	after, _, ok := validatorSet(res.State.Control().Anchors)
	if !ok || !after.Names(next.Header.NextValidators) {
		return ErrSnapshotHead
	}
	return nil
}
