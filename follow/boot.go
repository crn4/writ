package follow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/snapstart"
)

var (
	ErrNoSnapshot   = snapstart.ErrNoSnapshot
	ErrSnapshotGone = snapstart.ErrSnapshotGone
	ErrTried        = errors.New("follow: the last start from a snapshot did not finish; this start does not take one")
	ErrTriedAgain   = errors.New("follow: two starts from a snapshot for this trusted block did not finish; a new trusted block is needed")
	ErrSettled      = errors.New("follow: no start from a snapshot can reach this trusted block until it or the configuration changes")
	ErrSnapshotHead = snapstart.ErrSnapshotHead
	ErrLarge        = snapstart.ErrLarge
	ErrBusy         = errors.New("follow: no anchor gave a snapshot this time")
	ErrRefused      = errors.New("follow: an earlier start from a snapshot refused this trusted block; a new trusted block is needed")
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
	Rounds  int
	Beside  bool
	Before  func() error
	Replace func(from, to string) error
	crashes int
	absent  []bool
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

func Settle(dir string) (bool, error) {
	if _, err := os.Lstat(dir + ".stranded"); err == nil {
		if err := os.RemoveAll(dir + ".old"); err != nil {
			return false, err
		}
		if err := os.Remove(dir + ".stranded"); err != nil {
			return false, err
		}
	}
	restored, err := ledger.Restore(dir)
	if err != nil {
		return false, err
	}
	if _, err := os.Lstat(dir); err == nil {
		return restored, os.RemoveAll(dir + ".new")
	}
	return restored, nil
}

func (b *Boot) staging() string { return b.Dir + ".new" }
func (b *Boot) marker() string  { return b.Dir + ".tried" }
func (b *Boot) refusal() string { return b.Dir + ".refused" }

func trustRecord(t Trust) []byte {
	return []byte(strconv.FormatInt(t.Height, 10) + ":" + hex.EncodeToString(t.Hash[:]) + "\n")
}

func (b *Boot) refused() bool {
	r, err := os.ReadFile(b.refusal())
	return err == nil && bytes.Equal(r, trustRecord(b.Root))
}

func settle(err error) error { return fmt.Errorf("%w: %w", ErrSettled, err) }

func (b *Boot) mark(crashes int, building bool) error {
	r := strconv.FormatInt(b.Root.Height, 10) + ":" + hex.EncodeToString(b.Root.Hash[:]) + ":" + strconv.Itoa(crashes) + ":" + strconv.FormatBool(building) + "\n"
	return osfile.WriteAtomic(b.marker(), []byte(r), 0o600)
}

func (b *Boot) tried() error {
	raw, err := os.ReadFile(b.marker())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	f := strings.Split(strings.TrimSuffix(string(raw), "\n"), ":")
	crashes, cerr := 0, error(nil)
	if len(f) == 4 {
		crashes, cerr = strconv.Atoi(f[2])
	}
	if len(f) != 4 || cerr != nil || crashes < 0 || f[0]+":"+f[1]+"\n" != string(trustRecord(b.Root)) || f[3] != "true" && f[3] != "false" {
		return os.Remove(b.marker())
	}
	if f[3] == "true" {
		crashes++
	}
	b.crashes = crashes
	if crashes >= 2 {
		return errors.Join(settle(ErrTriedAgain), b.mark(crashes, false))
	}
	if f[3] == "true" {
		return errors.Join(ErrTried, b.mark(crashes, false))
	}
	return nil
}

func crashed(raw []byte) bool {
	return len(raw) == 0 || strings.HasSuffix(string(raw), ":true\n")
}

func (b *Boot) unmark() error {
	if b.Beside && b.crashes > 0 {
		return b.mark(b.crashes, false)
	}
	return os.Remove(b.marker())
}

func (b *Boot) refuse(err error) error {
	if !b.Beside || !errors.Is(err, ErrRoot) && !errors.Is(err, ErrExpired) {
		return err
	}
	return errors.Join(err, osfile.WriteAtomic(b.refusal(), trustRecord(b.Root), 0o600))
}

func (b *Boot) Run(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if _, err := os.Lstat(b.Dir); !b.Beside && !errors.Is(err, os.ErrNotExist) {
		return 0, errors.Join(ledger.ErrExists, err)
	}
	if err := os.MkdirAll(filepath.Dir(b.Dir), 0o700); err != nil {
		return 0, err
	}
	if err := os.RemoveAll(b.staging()); err != nil {
		return 0, err
	}
	if b.Beside && b.refused() {
		return 0, settle(ErrRefused)
	}
	if err := os.Remove(b.refusal()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if b.Beside {
		if err := b.tried(); err != nil {
			return 0, err
		}
	} else if raw, err := os.ReadFile(b.marker()); err == nil {
		if crashed(raw) {
			return 0, errors.Join(ErrTried, os.Remove(b.marker()))
		}
		if err := os.Remove(b.marker()); err != nil {
			return 0, err
		}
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
	h, err := b.rounds(ctx, sources, sha256.Sum256(canon))
	return h, b.refuse(err)
}

func (b *Boot) rounds(ctx context.Context, sources []Through, origin [sha256.Size]byte) (uint64, error) {
	round := b.round
	if b.Beside {
		round = b.besideRound
	}
	for n := 0; ; n++ {
		h, final, err := round(ctx, n, sources, origin)
		if final {
			return h, err
		}
		if b.Pause <= 0 {
			return h, errors.Join(ErrBusy, err)
		}
		if b.Rounds > 0 && n+1 >= b.Rounds {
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
	try, cancel := b.roundContext(ctx, n)
	defer cancel()
	var h uint64
	err, busy, unusable := error(ErrNoSnapshot), false, false
	for _, i := range b.order() {
		if h, _, err = b.from(try, b.Sources[i], sources, origin); err == nil {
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

func (b *Boot) besideRound(ctx context.Context, n int, sources []Through, origin [sha256.Size]byte) (uint64, bool, error) {
	try, cancel := b.roundContext(ctx, n)
	defer cancel()
	var h uint64
	var after error
	err, absent := error(ErrNoSnapshot), 0
	if len(b.absent) != len(b.Sources) {
		b.absent = make([]bool, len(b.Sources))
	}
	for _, i := range b.order() {
		if b.absent[i] {
			absent++
			continue
		}
		var downloaded bool
		if h, downloaded, err = b.from(try, b.Sources[i], sources, origin); err == nil {
			return h, true, nil
		}
		os.RemoveAll(b.staging())
		switch {
		case ctx.Err() != nil:
			return h, true, errors.Join(err, ctx.Err())
		case errors.Is(err, ledger.ErrSwap):
			return h, true, err
		case errors.Is(err, ErrUpgrade), errors.Is(err, ErrRoot), errors.Is(err, ErrExpired), errors.Is(err, ErrAnotherRoot):
			return h, true, settle(err)
		case downloaded && (errors.Is(err, ErrAhead) || errors.Is(err, ErrInstall)):
			return h, true, err
		case try.Err() != nil && after != nil:
			return h, true, after
		case try.Err() != nil:
			return h, false, err
		case downloaded:
			after = err
		case errors.Is(err, ErrNoSnapshot), errors.Is(err, ErrLarge):
			b.absent[i] = true
			absent++
		}
	}
	switch {
	case after != nil:
		return h, true, after
	case absent == len(b.Sources):
		return h, true, settle(err)
	}
	return h, false, err
}

func (b *Boot) roundContext(ctx context.Context, n int) (context.Context, context.CancelFunc) {
	if b.Round > 0 {
		return context.WithTimeout(ctx, b.Round<<min(n, roundGrowth))
	}
	return ctx, func() {}
}

func (b *Boot) order() []int {
	o := rand.Perm(len(b.Sources))
	return o
}

func unfit(err error) bool {
	for _, e := range []error{ErrNoSnapshot, ErrLarge, ErrSource, ErrAnswer, ErrTooLong, errCheck} {
		if errors.Is(err, e) {
			return true
		}
	}
	return errors.Is(err, ErrAnotherRoot)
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

func (b *Boot) from(ctx context.Context, s SnapshotSource, sources []Through, origin [sha256.Size]byte) (uint64, bool, error) {
	file, h, err := snapstart.Download(ctx, s, uint64(b.Root.Height), b.Max)
	if err != nil {
		return 0, false, err
	}
	if err := b.begin(); err != nil {
		return 0, true, errors.Join(ErrInstall, err)
	}
	h, err = b.build(ctx, s, sources, origin, file, h)
	if err != nil {
		return h, true, errors.Join(err, b.unmark())
	}
	os.Remove(b.marker())
	return h, true, nil
}

func (b *Boot) begin() error {
	if b.Beside {
		return b.mark(b.crashes, true)
	}
	return os.WriteFile(b.marker(), nil, 0o600)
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
	if b.Before != nil {
		if err := b.Before(); err != nil {
			return 0, errors.Join(ErrInstall, err)
		}
	}
	if err := b.install(); err != nil {
		return 0, errors.Join(ErrInstall, err)
	}
	return h, nil
}

func (b *Boot) install() error {
	if b.Beside && b.Replace != nil {
		return b.Replace(b.staging(), b.Dir)
	}
	if b.Beside {
		return ledger.Replace(b.staging(), b.Dir)
	}
	return ledger.Install(b.staging(), b.Dir)
}
