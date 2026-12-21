package follow

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"slices"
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
	ErrSettled      = errors.New("follow: no start from a snapshot can reach this trusted block until it or the configuration changes")
	ErrSnapshotHead = snapstart.ErrSnapshotHead
	ErrLarge        = snapstart.ErrLarge
	ErrBusy         = errors.New("follow: no anchor gave a snapshot this time")
	ErrNoTerm       = errors.New("follow: a start beside the ledger has no term for a refusal")
	ErrRefused      = errors.New("follow: an earlier start from a snapshot refused this trusted block; the next start from a snapshot waits until its term is over")
	errCheck        = errors.New("follow: the snapshot does not check")
	ErrInstall      = errors.New("follow: the ledger could not be written from the snapshot")
	ErrSlow         = errors.New("follow: the anchor took longer than a start from a snapshot allows")
)

var openLedger = ledger.Open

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
	Term    func(fails int) time.Duration
	Before  func() error
	Replace func(from, to string) error
	fails   int
	marked  bool
	spent   []reply
	used    []time.Duration
	part    snapstart.Partial
	blame   error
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

func (b *Boot) refused() (match, held bool, until time.Time) {
	r, err := os.ReadFile(b.refusal())
	if err != nil {
		return false, false, until
	}
	own := trustRecord(b.Root)
	rest, ok := bytes.CutPrefix(r, own[:len(own)-1])
	if !ok {
		return false, false, until
	}
	if string(rest) == "\n" {
		return true, false, until
	}
	field, colon := strings.CutPrefix(string(rest), ":")
	field, line := strings.CutSuffix(field, "\n")
	field, rules, ruled := strings.Cut(field, ":")
	term, err := strconv.ParseInt(field, 10, 64)
	if !colon || !line || err != nil || term < 0 {
		return false, false, until
	}
	if !ruled || rules != strconv.FormatUint(fold.Rules, 10) {
		return true, false, until
	}
	info, err := os.Stat(b.refusal())
	if err != nil {
		return true, false, until
	}
	at, now := info.ModTime(), b.clock()
	until = at.Add(time.Duration(term))
	return true, !at.After(now) && now.Before(until), until
}

func (b *Boot) clock() time.Time {
	if b.Now == nil {
		return time.Now()
	}
	return b.Now()
}

func (b *Boot) refuse() error {
	p := max(b.Term(b.fails), 0)
	term := p/2 + rand.N(p/2+1)
	own := trustRecord(b.Root)
	r := append(own[:len(own)-1:len(own)-1], ":"+strconv.FormatInt(int64(term), 10)+":"+strconv.FormatUint(fold.Rules, 10)+"\n"...)
	if err := osfile.WriteAtomic(b.refusal(), r, 0o600); err != nil {
		return err
	}
	now := b.clock()
	return os.Chtimes(b.refusal(), now, now)
}

func settle(err error) error { return fmt.Errorf("%w: %w", ErrSettled, err) }

func (b *Boot) mark(fails int, building bool) error {
	r := strconv.FormatInt(b.Root.Height, 10) + ":" + hex.EncodeToString(b.Root.Hash[:]) + ":" + failsTag + ":" + strconv.Itoa(fails) + ":" + strconv.FormatBool(building) + "\n"
	b.marked = building
	return osfile.WriteAtomic(b.marker(), []byte(r), 0o600)
}

func (b *Boot) Fails() int { return b.fails }

func (b *Boot) record() (fails int, building, ok bool, err error) {
	raw, err := os.ReadFile(b.marker())
	if err != nil {
		return 0, false, false, err
	}
	f := strings.Split(strings.TrimSuffix(string(raw), "\n"), ":")
	if len(f) == 4 {
		f = []string{f[0], f[1], failsTag, f[2], f[3]}
	}
	if len(f) != 5 || f[2] != failsTag || f[0]+":"+f[1]+"\n" != string(trustRecord(b.Root)) || f[4] != "true" && f[4] != "false" {
		return 0, false, false, nil
	}
	fails, err = strconv.Atoi(f[3])
	if err != nil || fails < 0 || fails > maxFails {
		return 0, false, false, nil
	}
	return fails, f[4] == "true", true, nil
}

func (b *Boot) tried() error {
	fails, building, ok, err := b.record()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !ok {
		return os.Remove(b.marker())
	}
	b.fails = fails
	if building {
		b.fails = min(fails+1, maxFails)
		return errors.Join(ErrTried, b.mark(b.fails, false))
	}
	return nil
}

const (
	maxFails = 1 << 20
	failsTag = "fails"
)

func (b *Boot) ended(ctx context.Context, err error) error {
	if err == nil || !b.Beside {
		return err
	}
	if ctx.Err() == nil {
		b.fails = min(b.fails+1, maxFails)
		if errors.Is(err, ErrRoot) || errors.Is(err, ErrExpired) || errors.Is(err, ErrUpgrade) {
			err = errors.Join(err, b.refuse())
		}
	}
	if b.fails == 0 {
		return errors.Join(err, os.Remove(b.marker()))
	}
	return errors.Join(err, b.mark(b.fails, false))
}

func crashed(raw []byte) bool {
	return len(raw) == 0 || strings.HasSuffix(string(raw), ":true\n")
}

func (b *Boot) unmark() error {
	if b.Beside {
		return nil
	}
	return os.Remove(b.marker())
}

func (b *Boot) Run(ctx context.Context) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if b.Beside && b.Term == nil {
		return 0, ErrNoTerm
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
	b.fails, b.marked = 0, false
	refused, held, until := b.refused()
	if !b.Beside || !refused {
		if err := os.Remove(b.refusal()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
	}
	if b.Beside {
		err := b.tried()
		if held {
			return 0, errors.Join(fmt.Errorf("%w; its term ends at %s", ErrRefused, until.Format(time.RFC3339)), err)
		}
		if err != nil {
			return 0, err
		}
		if refused {
			if err := b.refuse(); err != nil {
				return 0, err
			}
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
	return h, b.ended(ctx, err)
}

func (b *Boot) rounds(ctx context.Context, sources []Through, origin [sha256.Size]byte) (uint64, error) {
	b.spent = make([]reply, len(b.Sources))
	b.used = make([]time.Duration, len(b.Sources))
	b.part = snapstart.Partial{}
	b.blame = nil
	start := time.Now()
	for n := 0; ; n++ {
		h, final, err := b.round(ctx, n, sources, origin, start)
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

type reply uint8

const (
	replyAgain reply = iota
	replyQuiet
	replyAbsent
	replyFault
	replySettled
	replyStop
)

func kind(err error, beside bool) reply {
	switch {
	case errors.Is(err, ErrInstall), errors.Is(err, ledger.ErrSwap):
		return replyStop
	case errors.Is(err, ErrAnotherRoot):
		return replyFault
	case errors.Is(err, ErrUpgrade):
		if beside {
			return replySettled
		}
		return replyStop
	case errors.Is(err, ErrRoot), errors.Is(err, ErrExpired):
		return replyStop
	case Fatal(err), errors.Is(err, ErrAhead):
		return replyStop
	case errors.Is(err, ErrNoSnapshot), errors.Is(err, ErrLarge):
		return replyAbsent
	case errors.Is(err, ErrSource), errors.Is(err, ErrAnswer), errors.Is(err, ErrTooLong), errors.Is(err, errCheck):
		return replyFault
	case silent(err):
		return replyQuiet
	}
	return replyAgain
}

func SourceFault(err error) bool {
	return kind(err, false) == replyFault || errors.Is(err, ErrSlow)
}

func (b *Boot) hold() time.Duration {
	return b.Round * (2<<roundGrowth - 1)
}

func (b *Boot) budget() time.Duration {
	if b.Round <= 0 {
		return 0
	}
	if b.Pause > 0 && b.Rounds == 0 {
		return b.hold()
	}
	all := b.Round
	for n := 1; n < b.Rounds && b.Pause > 0; n++ {
		all += b.Round << min(n, roundGrowth)
	}
	if b.Pause > 0 && b.unspent() > 1 {
		return all / 2
	}
	return all
}

func (b *Boot) unspent() int {
	n := 0
	for _, v := range b.spent {
		if v == replyAgain {
			n++
		}
	}
	return n
}

func (b *Boot) over(i int) bool {
	return b.budget() > 0 && b.used[i] >= b.budget()
}

func (b *Boot) resuming(i int) bool {
	return b.part.Source == i && b.part.Size > 0
}

const maxMisses = 3

func (b *Boot) turn(try context.Context, i int, sources []Through, origin [sha256.Size]byte) (uint64, error) {
	held, misses := b.resuming(i), 0
	mark := time.Now()
	for {
		h, got, err := b.from(try, i, sources, origin)
		if held = held || got; held {
			b.used[i] += time.Since(mark)
		}
		mark = time.Now()
		if got {
			misses = 0
		} else {
			misses++
		}
		if err == nil || !b.resuming(i) || misses > maxMisses || try.Err() != nil || b.over(i) || kind(err, b.Beside) > replyQuiet || errors.Is(err, ErrSnapshotGone) {
			return h, err
		}
		if sleep(try, b.between(misses)) != nil {
			return h, err
		}
	}
}

func (b *Boot) between(misses int) time.Duration {
	base := cmp.Or(b.Pause, b.Round>>6)
	return min(base<<misses, max(b.Longest, base))
}

func (b *Boot) round(ctx context.Context, n int, sources []Through, origin [sha256.Size]byte, start time.Time) (uint64, bool, error) {
	try, cancel := b.roundContext(ctx, n)
	defer cancel()
	var h uint64
	err, busy := error(ErrNoSnapshot), false
	for _, i := range b.order() {
		if b.spent[i] != replyAgain {
			continue
		}
		if h, err = b.turn(try, i, sources, origin); err == nil {
			return h, true, nil
		}
		os.RemoveAll(b.staging())
		if ctx.Err() != nil {
			return h, true, errors.Join(err, ctx.Err())
		}
		v := kind(err, b.Beside)
		switch {
		case v == replyStop:
			return h, true, err
		case v == replySettled:
			return h, true, settle(err)
		case try.Err() != nil:
			return h, false, err
		case v <= replyQuiet && b.over(i):
			v, err = replyFault, errors.Join(ErrSlow, err)
		}
		b.part = snapstart.Partial{}
		if v > replyQuiet {
			b.spent[i] = v
			if v == replyFault || b.blame == nil {
				b.blame = err
			}
		}
		busy = busy || v == replyAgain
	}
	spent := 0
	for _, v := range b.spent {
		if v != replyAgain {
			spent++
		}
	}
	last := b.Pause <= 0 || b.Rounds > 0 && n+1 >= b.Rounds
	switch {
	case spent == len(b.spent):
		return h, true, b.blame
	case !b.Beside && !busy && spent > 0 && (last || time.Since(start) >= b.hold()):
		return h, true, b.blame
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
	if b.part.Size == 0 {
		return o
	}
	at := slices.Index(o, b.part.Source)
	if at > 0 {
		o[0], o[at] = o[at], o[0]
	}
	return o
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

func (b *Boot) from(ctx context.Context, i int, sources []Through, origin [sha256.Size]byte) (uint64, bool, error) {
	had := len(b.part.Data)
	limited, cancel := ctx, context.CancelFunc(func() {})
	if budget := b.budget(); budget > 0 {
		limited, cancel = context.WithTimeout(ctx, budget-b.used[i])
	}
	defer cancel()
	file, h, err := snapstart.Resume(limited, b.marking(b.Sources[i]), i, uint64(b.Root.Height), b.Max, &b.part)
	if err != nil {
		return 0, len(b.part.Data) > had, err
	}
	at := h
	if err := b.begin(); err != nil {
		return 0, true, errors.Join(ErrInstall, err)
	}
	h, err = b.build(limited, b.Sources[i], sources, origin, file, h)
	if err != nil {
		if ctx.Err() != nil && kind(err, b.Beside) <= replyQuiet {
			b.part = snapstart.Partial{Source: i, Height: at, Size: uint64(len(file)), Data: file}
		}
		return h, true, errors.Join(err, b.unmark())
	}
	os.Remove(b.marker())
	os.Remove(b.refusal())
	return h, true, nil
}

func (b *Boot) begin() error {
	if b.Beside {
		if b.marked {
			return nil
		}
		return b.mark(b.fails, true)
	}
	return os.WriteFile(b.marker(), nil, 0o600)
}

type marking struct {
	SnapshotSource
	b *Boot
}

func (b *Boot) marking(s SnapshotSource) SnapshotSource {
	if !b.Beside {
		return s
	}
	return marking{s, b}
}

func (m marking) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	p, err := m.SnapshotSource.Piece(ctx, below, height, off)
	if len(p.Data) > 0 {
		if merr := m.b.begin(); merr != nil {
			return Piece{}, errors.Join(ErrInstall, merr)
		}
	}
	return p, err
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
	l, err := openLedger(b.staging(), fold.Ed25519P256{})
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
