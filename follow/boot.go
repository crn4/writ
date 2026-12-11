package follow

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/rand/v2"
	"net/url"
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
	ErrLarge        = snapstart.ErrLarge
	ErrBusy         = errors.New("follow: no anchor gave a snapshot this time")
	errCheck        = errors.New("follow: the snapshot does not check")
	ErrInstall      = errors.New("follow: the ledger could not be written from the snapshot")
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
	Round   time.Duration
	Pause   time.Duration
	Longest time.Duration
	Failed  func(round int, err error)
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
	sources := make([]Through, len(b.Sources))
	for i := range b.Sources {
		sources[i] = b.Sources[i]
	}
	return b.rounds(ctx, sources, sha256.Sum256(canon))
}

func (b *Boot) rounds(ctx context.Context, sources []Through, origin [sha256.Size]byte) (uint64, error) {
	for n := 0; ; n++ {
		h, final, err := b.round(ctx, n, sources, origin)
		if final {
			return h, err
		}
		if b.Pause <= 0 {
			return h, errors.Join(ErrBusy, err)
		}
		if b.Failed != nil {
			b.Failed(n, err)
		}
		if sleep(ctx, jitter(b.Pause, b.Longest, n)) != nil {
			return 0, errors.Join(err, ctx.Err())
		}
	}
}

func (b *Boot) round(ctx context.Context, n int, sources []Through, origin [sha256.Size]byte) (uint64, bool, error) {
	try := ctx
	if b.Round > 0 {
		var cancel context.CancelFunc
		try, cancel = context.WithTimeout(ctx, b.Round<<min(n, roundGrowth))
		defer cancel()
	}
	var h uint64
	err, busy, unusable := error(ErrNoSnapshot), false, false
	for _, i := range rand.Perm(len(b.Sources)) {
		if h, err = b.from(try, b.Sources[i], sources, origin); err == nil {
			return h, true, nil
		}
		os.RemoveAll(b.staging())
		if ctx.Err() != nil {
			return h, true, errors.Join(err, ctx.Err())
		}
		if Fatal(err) || errors.Is(err, ErrInstall) {
			return h, true, err
		}
		switch {
		case try.Err() != nil:
			return h, false, err
		case unfit(err):
			unusable = true
		case errors.Is(err, ErrPending):
			busy = true
		case silent(err):
		default:
			busy = true
		}
	}
	return h, unusable && !busy, err
}

func unfit(err error) bool {
	for _, e := range []error{ErrNoSnapshot, ErrLarge, ErrSource, ErrAnswer, ErrTooLong, errCheck} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func silent(err error) bool {
	var u *url.Error
	return errors.As(err, &u) || errors.Is(err, context.DeadlineExceeded)
}

const roundGrowth = 3

func jitter(pause, longest time.Duration, n int) time.Duration {
	d := pause
	for range min(n, 30) {
		if d >= longest {
			break
		}
		d *= 2
	}
	d = min(d, max(longest, pause))
	return d/2 + rand.N(d/2+1)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (b *Boot) from(ctx context.Context, s SnapshotSource, sources []Through, origin [sha256.Size]byte) (uint64, error) {
	file, h, err := snapstart.Download(ctx, s, uint64(b.Root.Height), b.Max)
	if err != nil {
		return 0, err
	}
	if err := os.WriteFile(b.marker(), nil, 0o600); err != nil {
		return 0, errors.Join(ErrInstall, err)
	}
	h, err = b.build(ctx, s, sources, origin, file, h)
	return h, errors.Join(err, os.Remove(b.marker()))
}

func (b *Boot) build(ctx context.Context, s SnapshotSource, sources []Through, origin [sha256.Size]byte, file []byte, h uint64) (uint64, error) {
	at, next, err := snapstart.Headers(ctx, s, int64(h))
	if err != nil {
		return 0, err
	}
	if _, err := snapstart.Check(file, h, at, next, origin, []byte(b.Genesis.ChainID), b.Threads); err != nil {
		return 0, errors.Join(errCheck, err)
	}
	if err := ledger.InitSnapshot(b.staging(), file); err != nil {
		return 0, errors.Join(ErrInstall, err)
	}
	l, err := ledger.Open(b.staging(), fold.Ed25519P256{})
	if err != nil {
		return 0, errors.Join(ErrInstall, err)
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
	if err := ledger.Install(b.staging(), b.Dir); err != nil {
		return 0, errors.Join(ErrInstall, err)
	}
	return h, nil
}
