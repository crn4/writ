package follow

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"time"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/snapstart"
)

var (
	ErrNoSnapshot   = snapstart.ErrNoSnapshot
	ErrSnapshotGone = snapstart.ErrSnapshotGone
	ErrTried        = errors.New("follow: the last start from a snapshot did not finish; this start replays from the genesis")
	ErrSnapshotHead = snapstart.ErrSnapshotHead
)

type Piece = snapstart.Piece

type SnapshotSource = snapstart.Source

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

func ClearPartial(dir string) (bool, error) {
	if _, err := os.Lstat(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	if _, err := os.Lstat(filepath.Join(dir, ledger.GenesisFile)); !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, os.RemoveAll(dir)
}

func (b *Boot) staging() string { return b.Dir + ".new" }
func (b *Boot) marker() string  { return b.Dir + ".tried" }

func (b *Boot) Run(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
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
	for _, i := range rand.Perm(len(b.Sources)) {
		if h, err = b.from(ctx, b.Sources[i], sources, sha256.Sum256(canon)); err == nil {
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
	file, h, err := snapstart.Download(ctx, s, uint64(b.Root.Height), b.Max)
	if err != nil {
		return 0, err
	}
	at, next, err := snapstart.Headers(ctx, s, int64(h))
	if err != nil {
		return 0, err
	}
	if _, err := snapstart.Check(file, h, at, next, origin, []byte(b.Genesis.ChainID), b.Threads); err != nil {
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
