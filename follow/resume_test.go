package follow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/snapstart"
)

type cutSource struct {
	*snapSource
	cut   int
	err   error
	delay time.Duration
	offs  []uint64
	edit  func(off uint64, data []byte) []byte
	then  error
	stall bool
	name  int
	log   *[]int
}

func (s *cutSource) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	if s.log != nil {
		*s.log = append(*s.log, s.name)
	}
	if err := ctx.Err(); err != nil {
		return Piece{}, err
	}
	s.offs = append(s.offs, off)
	time.Sleep(s.delay)
	if s.then != nil && len(s.offs) > 1 {
		return Piece{}, s.then
	}
	if s.stall && len(s.offs)%2 == 0 {
		return Piece{}, ErrIdle
	}
	p, err := s.snapSource.Piece(ctx, below, height, off)
	if err != nil {
		return p, err
	}
	if s.edit != nil {
		p.Data = s.edit(off, p.Data)
	}
	if s.cut == 0 || len(p.Data) <= s.cut {
		return p, nil
	}
	p.Data = p.Data[:s.cut]
	return p, s.err
}

func (c *testChain) cutting(file []byte, at int64, cut int) *cutSource {
	return &cutSource{snapSource: &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20}, cut: cut, err: ErrIdle}
}

func TestBootResumes(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	cut := len(file)/5 + 1
	for _, mode := range []struct {
		name string
		err  error
	}{{"after the anchor fell silent", ErrIdle}, {"after the connection was cut", io.ErrUnexpectedEOF}} {
		t.Run(mode.name, func(t *testing.T) {
			src := c.cutting(file, at, cut)
			src.err = mode.err
			b, dir := c.boot(t, c.trust(c.top), src)
			b.Pause, b.Longest = time.Millisecond, 2*time.Millisecond
			bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			if _, err := b.Run(bounded); err != nil {
				t.Fatal(err)
			}
			c.same(t, opened(t, dir))
			for i, off := range src.offs {
				if off != uint64(i*cut) {
					t.Fatalf("asked %v, want steps of %d", src.offs, cut)
				}
			}
			if len(src.offs) != (len(file)+cut-1)/cut {
				t.Fatalf("%d requests for %d bytes in steps of %d", len(src.offs), len(file), cut)
			}
		})
	}
}

func TestBootResumesOnlyTheSameSource(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	for range 8 {
		a := c.cutting(file, at, len(file)/3)
		a.then = errDown
		other := c.cutting(file, at, 0)
		other.change = func(int, *Piece) error {
			if len(a.offs) == 0 {
				return errors.New("snapstart: snapshot: 429 Too Many Requests")
			}
			return nil
		}
		b, dir := c.boot(t, c.trust(c.top), a, other)
		b.Pause, b.Longest = time.Millisecond, 2*time.Millisecond
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := b.Run(bounded)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		c.same(t, opened(t, dir))
		for _, off := range other.offs {
			if off != 0 {
				t.Fatalf("another source was asked to go on from %d", off)
			}
		}
	}
}

func TestBootResumedPrefixStillChecks(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	src := c.cutting(file, at, len(file)/2)
	src.edit = func(off uint64, data []byte) []byte {
		if off != 0 {
			return data
		}
		bad := append([]byte(nil), data...)
		bad[len(bad)/4] ^= 1
		return bad
	}
	b, dir := c.boot(t, c.trust(c.top), src)
	b.Pause, b.Longest = time.Millisecond, 2*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := b.Run(bounded); !errors.Is(err, errCheck) {
		t.Fatalf("an altered prefix: %v", err)
	}
	if len(src.offs) != 2 || src.offs[1] == 0 {
		t.Fatalf("asked %v", src.offs)
	}
	if b.part.Size != 0 || len(b.part.Data) != 0 {
		t.Fatal("the partial download is kept after its check failed")
	}
	absent(t, dir, b.staging(), b.marker())
}

func TestBootTrickleIsBounded(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	src := c.cutting(file, at, 1)
	src.delay = 5 * time.Millisecond
	b, dir := c.boot(t, c.trust(c.top), src)
	b.Round, b.Pause, b.Longest = 10*time.Millisecond, time.Millisecond, 2*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := b.Run(bounded); !errors.Is(err, ErrSlow) || bounded.Err() != nil {
		t.Fatalf("a trickling anchor: %v", err)
	}
	if len(src.offs) >= len(file) {
		t.Fatalf("the trickle ran to the end: %d requests", len(src.offs))
	}
	absent(t, dir, b.staging(), b.marker())
}

func TestBootDropsThePartialOfAFaultySource(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	src := c.cutting(file, at, len(file)/2)
	src.then = ErrTooLong
	b, _ := c.boot(t, c.trust(c.top), src)
	b.Pause, b.Longest = time.Millisecond, 2*time.Millisecond
	if _, err := b.Run(ctx); !errors.Is(err, ErrTooLong) || len(src.offs) != 2 {
		t.Fatalf("asked %v: %v", src.offs, err)
	}
	if b.part.Size != 0 || len(b.part.Data) != 0 {
		t.Fatal("the partial download of a faulty source is kept")
	}
}

func TestBootWaitsForSilentAnchors(t *testing.T) {
	c := busyChain(t)
	c.quiet(2)
	down := &cutSource{snapSource: &snapSource{source: &source{c: c, err: errDown}, err: errDown}, delay: 20 * time.Millisecond}
	b, _ := c.boot(t, c.trust(c.top), down)
	b.Round, b.Pause, b.Longest = 10*time.Millisecond, time.Millisecond, 2*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if _, err := b.Run(bounded); bounded.Err() == nil {
		t.Fatalf("a silent anchor ended the first start: %v", err)
	}
}

func TestBootRefusesAPieceBeyondTheSize(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	half := len(file) / 2
	src := c.cutting(file, at, 0)
	src.piece = half
	src.edit = func(off uint64, data []byte) []byte {
		if off == 0 {
			return data
		}
		return append(append([]byte(nil), data...), 0)
	}
	b, _ := c.boot(t, c.trust(c.top), src)
	b.Pause, b.Longest = time.Millisecond, 2*time.Millisecond
	if _, err := b.Run(ctx); !errors.Is(err, ErrSource) || len(src.offs) != 2 {
		t.Fatalf("asked %v: %v", src.offs, err)
	}
}

func TestBootAsksTheOwnerFirst(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	for range 8 {
		var log []int
		owner := c.cutting(file, at, len(file)/6+1)
		owner.name, owner.log, owner.delay = 1, &log, 15*time.Millisecond
		down := &cutSource{snapSource: &snapSource{source: &source{c: c, err: errDown}, err: errDown}, name: 2, log: &log}
		b, dir := c.boot(t, c.trust(c.top), down, owner)
		b.Round, b.Pause, b.Longest = 40*time.Millisecond, time.Millisecond, 2*time.Millisecond
		rounds := 1
		b.Failed = func(int, error) { rounds++ }
		bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
		if _, err := b.Run(bounded); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
		c.same(t, opened(t, dir))
		if rounds < 2 {
			t.Fatalf("the download ended in one round: %v", owner.offs)
		}
		for i, off := range owner.offs {
			if i > 0 && off <= owner.offs[i-1] {
				t.Fatalf("a turn cut by the round lost its partial download: %v", owner.offs)
			}
		}
		seen := false
		for _, n := range log {
			if n == 2 && seen {
				t.Fatalf("the silent anchor was asked while the partial download was held: %v", log)
			}
			seen = seen || n == 1
		}
	}
}

type heldCheck struct {
	*cutSource
	held  bool
	every bool
	fail  bool
	upTo  int64
}

func (s *heldCheck) Through(ctx context.Context, from, to int64) (Page, error) {
	if (!s.held || s.every) && (s.upTo == 0 || to <= s.upTo) {
		s.held = true
		<-ctx.Done()
		if s.fail {
			return Page{}, ctx.Err()
		}
	}
	return s.cutSource.Through(ctx, from, to)
}

func TestBootKeepsTheFileWhenTheRoundCutsItsCheck(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	var log []int
	owner := &heldCheck{cutSource: c.cutting(file, at, 0), fail: true}
	owner.name, owner.log = 1, &log
	down := &cutSource{snapSource: &snapSource{source: &source{c: c, err: errDown}, err: errDown}, name: 2, log: &log}
	b, dir := c.boot(t, c.trust(c.top), down, owner)
	b.Round, b.Pause, b.Longest = 200*time.Millisecond, time.Millisecond, 2*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := b.Run(bounded); err != nil {
		t.Fatal(err)
	}
	c.same(t, opened(t, dir))
	if !owner.held || len(owner.offs) != 1 {
		t.Fatalf("a file whose check the round cut was downloaded again: %v", owner.offs)
	}
	seen := false
	for _, n := range log {
		if n == 2 && seen {
			t.Fatalf("the silent anchor was asked while the downloaded file was held: %v", log)
		}
		seen = seen || n == 1
	}
}

func TestBootDropsAFileThatFailsItsCheckAtTheDeadline(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	liar := &heldCheck{cutSource: c.cutting(file, at, 0)}
	liar.edit = func(off uint64, data []byte) []byte {
		data = append([]byte(nil), data...)
		data[len(data)-1] ^= 1
		return data
	}
	b, _ := c.boot(t, c.trust(c.top), liar)
	b.Round, b.Pause, b.Longest = 200*time.Millisecond, time.Millisecond, 2*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := b.Run(bounded); !errors.Is(err, errCheck) {
		t.Fatal(err)
	}
	if !liar.held || len(liar.offs) != 2 || liar.offs[1] != 0 || b.spent[0] != replyFault {
		t.Fatalf("a file that failed its check was kept: %v, %d", liar.offs, b.spent[0])
	}
}

func TestBootBudgetBoundsAKeptFile(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	staller := &heldCheck{cutSource: c.cutting(file, at, 0), every: true, fail: true}
	b, _ := c.boot(t, c.trust(c.top), staller)
	b.Round, b.Pause, b.Longest = 20*time.Millisecond, time.Millisecond, 2*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	_, err := b.Run(bounded)
	if !errors.Is(err, ErrSlow) || bounded.Err() != nil || b.spent[0] != replyFault || len(b.part.Data) != 0 {
		t.Fatalf("an anchor whose check every round cuts kept its file past its budget: %v after %v of %v", err, b.used[0], b.budget())
	}
}

func TestBootBudgetBoundsTheCheck(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	first := 0
	for range 40 {
		var log []int
		staller := &heldCheck{cutSource: c.cutting(file, at, 0), every: true, fail: true, upTo: at + 1}
		staller.name, staller.log = 1, &log
		honest := c.cutting(file, at, 0)
		honest.name, honest.log = 2, &log
		b, dir := c.boot(t, c.trust(c.top), staller, honest)
		b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 4, 20*time.Millisecond, time.Millisecond, 2*time.Millisecond
		c.below(t, dir, 3)
		bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err := b.Run(bounded)
		cancel()
		if log[0] != 1 {
			continue
		}
		first++
		if half := b.Round * (1 + 2 + 4 + 8) / 2; err != nil || b.used[0] > half*3/2 || b.spent[0] != replyFault {
			t.Fatalf("an anchor that holds the check of its file past its budget: %v after %v of %v", err, b.used[0], half)
		}
		c.same(t, opened(t, dir))
		if first == 3 {
			return
		}
	}
	t.Fatalf("the anchor that holds its check was asked first %d times", first)
}

func TestBootQuietCheckFailureDropsTheFile(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	owner := c.cutting(file, at, 0)
	owner.pageErr = errDown
	honest := c.cutting(file, at, 0)
	honest.change = func(int, *Piece) error {
		if len(owner.offs) == 0 {
			return errors.New("snapstart: snapshot: 429 Too Many Requests")
		}
		return nil
	}
	b, dir := c.boot(t, c.trust(c.top), owner, honest)
	b.Round, b.Pause, b.Longest = 50*time.Millisecond, time.Millisecond, 2*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := b.Run(bounded); err != nil || b.spent[0] != replyAgain {
		t.Fatalf("a file whose headers failed before the end of the round was kept: %v, %v", err, b.spent)
	}
	c.same(t, opened(t, dir))
}

func TestBootTurnEndsAfterMisses(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	for range 4 {
		burner := c.turnSource(file, at, 1, io.ErrUnexpectedEOF)
		burner.reply = func(n int) error {
			if n%5 != 1 {
				return errTooMany
			}
			return nil
		}
		honest := c.cutting(file, at, 0)
		b, dir := c.boot(t, c.trust(c.top), burner, honest)
		b.Round, b.Pause, b.Longest = 100*time.Millisecond, time.Millisecond, 2*time.Millisecond
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := b.Run(bounded)
		cancel()
		if err != nil || burner.calls > maxMisses+2 || b.spent[0] != replyAgain {
			t.Fatalf("an anchor that sends a byte and then refuses: %v; asked %d times, %d", err, burner.calls, b.spent[0])
		}
		c.same(t, opened(t, dir))
	}
}

func TestBootTricklingOwnerFirstIsBounded(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	trickle := c.cutting(file, at, 1)
	trickle.err, trickle.delay = nil, 5*time.Millisecond
	honest := c.cutting(file, at, 0)
	honest.change = func(n int, _ *Piece) error {
		if n == 1 {
			return errors.New("snapstart: snapshot: 429 Too Many Requests")
		}
		return nil
	}
	b, dir := c.boot(t, c.trust(c.top), trickle, honest)
	b.Round, b.Pause, b.Longest = 10*time.Millisecond, time.Millisecond, 2*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := b.Run(bounded); err != nil {
		t.Fatal(err)
	}
	c.same(t, opened(t, dir))
	if b.spent[0] != replyFault || b.used[0] < b.hold() {
		t.Fatalf("the trickling owner: %d after %v", b.spent[0], b.used[0])
	}
	if took := time.Since(start); took > 2*b.hold()+time.Second {
		t.Fatalf("the trickling owner held the start %v", took)
	}
}

func TestBootReportsTheFaultySource(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	for range 8 {
		none := &snapSource{source: &source{c: c}}
		long := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20, err: ErrTooLong}
		b, _ := c.boot(t, c.trust(c.top), none, long, &snapSource{source: &source{c: c}})
		b.Pause, b.Longest = time.Millisecond, 2*time.Millisecond
		if _, err := b.Run(ctx); !errors.Is(err, ErrTooLong) {
			t.Fatalf("every anchor spent: %v", err)
		}
	}
}

func TestBootTwoAnchorsThatCutTheirAnswers(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	cut := len(file)/6 + 1
	for _, cause := range []error{ErrIdle, io.ErrUnexpectedEOF} {
		a, other := c.cutting(file, at, cut), c.cutting(file, at, cut)
		a.err, other.err = cause, cause
		b, dir := c.boot(t, c.trust(c.top), a, other)
		b.Round, b.Pause, b.Longest = time.Second, time.Millisecond, 2*time.Millisecond
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := b.Run(bounded)
		cancel()
		if err != nil {
			t.Fatalf("%v: %v; asked %v and %v", cause, err, a.offs, other.offs)
		}
		c.same(t, opened(t, dir))
		if len(a.offs)+len(other.offs) > (len(file)+cut-1)/cut+2 {
			t.Fatalf("%v: asked %v and %v", cause, a.offs, other.offs)
		}
	}
}

func TestBootBesideTricklingOwner(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	file := c.snapshotAt(at, 0)
	c.quiet(2)
	for range 8 {
		trickle := c.cutting(file, at, 1)
		trickle.err, trickle.delay = nil, 2*time.Millisecond
		honest := c.cutting(file, at, 0)
		honest.change = func(int, *Piece) error {
			if len(trickle.offs) == 0 {
				return errDown
			}
			return nil
		}
		b, dir := c.boot(t, c.trust(c.top), trickle, honest)
		b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 4, 20*time.Millisecond, time.Millisecond, 2*time.Millisecond
		c.below(t, dir, 3)
		bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err := b.Run(bounded)
		cancel()
		if err != nil || b.spent[0] != replyFault {
			t.Fatalf("a trickling owner beside an honest anchor: %v; the trickle used %v of %v", err, b.used[0], b.budget())
		}
		c.same(t, opened(t, dir))
	}
}

type goneOnResume struct {
	*snapSource
	offs []uint64
}

func (s *goneOnResume) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	s.offs = append(s.offs, off)
	if height != 0 {
		return Piece{}, ErrSnapshotGone
	}
	p, err := s.snapSource.Piece(ctx, below, height, off)
	if err != nil || len(s.offs) > 1 {
		return p, err
	}
	p.Data = p.Data[:len(p.Data)/3]
	return p, ErrIdle
}

func TestBootGoneDropsThePartial(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	src := &goneOnResume{snapSource: &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20}}
	b, dir := c.boot(t, c.trust(c.top), src)
	b.Pause, b.Longest = time.Millisecond, 2*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := b.Run(bounded); err != nil || len(src.offs) != 3 || src.offs[2] != 0 {
		t.Fatalf("a snapshot removed while resuming: %v, asked %v", err, src.offs[:min(len(src.offs), 8)])
	}
	c.same(t, opened(t, dir))
}

func TestResumeStartsOverForAnotherSource(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	var p snapstart.Partial
	first := c.cutting(file, at, len(file)/3)
	if _, _, err := snapstart.Resume(ctx, first, 0, uint64(c.top), 64<<20, &p); !errors.Is(err, ErrIdle) || len(p.Data) != len(file)/3 {
		t.Fatalf("the first source: %v, %d bytes", err, len(p.Data))
	}
	other := c.cutting(file, at, 0)
	if got, _, err := snapstart.Resume(ctx, other, 1, uint64(c.top), 64<<20, &p); err != nil || len(got) != len(file) || len(other.offs) != 1 || other.offs[0] != 0 {
		t.Fatalf("another source: %v, asked %v", err, other.offs)
	}
}

func TestBootOneRoundVerdict(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	none := func() SnapshotSource { return &snapSource{source: &source{c: c}} }
	failing := func(err error) SnapshotSource {
		return &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20, err: err}
	}
	busy := failing(errors.New("snapstart: snapshot: 429 Too Many Requests"))
	for _, tc := range []struct {
		name    string
		sources []SnapshotSource
		final   bool
	}{
		{"one without a snapshot, one down", []SnapshotSource{none(), failing(errDown)}, true},
		{"one too long, one down", []SnapshotSource{failing(ErrTooLong), failing(errDown)}, true},
		{"one without a snapshot, one busy", []SnapshotSource{none(), busy}, false},
		{"every anchor down", []SnapshotSource{failing(errDown), failing(errDown)}, false},
	} {
		for _, rounds := range []int{-1, 0, 3} {
			b, _ := c.boot(t, c.trust(c.top), tc.sources...)
			b.Round, b.Longest = time.Second, 2*time.Millisecond
			if rounds < 0 {
				b.Round = 0
			}
			if rounds > 0 {
				b.Pause, b.Rounds = time.Millisecond, rounds
			}
			bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, err := b.Run(bounded)
			expired := bounded.Err()
			cancel()
			if final := err != nil && !errors.Is(err, ErrBusy); final != tc.final || expired != nil {
				t.Fatalf("%s, %d rounds: final %v: %v", tc.name, rounds, final, err)
			}
		}
	}
}

type lateSource struct {
	*snapSource
	err    error
	asked  int
	expire bool
}

func (s *lateSource) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	s.asked++
	if s.asked == 1 && s.expire {
		<-ctx.Done()
	}
	return Piece{}, s.err
}

func TestBootNoVerdictAfterTheRound(t *testing.T) {
	c := busyChain(t)
	c.quiet(2)
	src := &lateSource{snapSource: &snapSource{source: &source{c: c}}, err: ErrTooLong, expire: true}
	b, _ := c.boot(t, c.trust(c.top), src)
	b.Round, b.Pause, b.Longest, b.Rounds = 20*time.Millisecond, time.Millisecond, 2*time.Millisecond, 3
	_, err := b.Run(ctx)
	if !errors.Is(err, ErrTooLong) || src.asked != 2 {
		t.Fatalf("asked %d times: %v", src.asked, err)
	}
}

func TestBootVerdict(t *testing.T) {
	pending := func(err error) error { return fmt.Errorf("%w: %w", ErrPending, err) }
	for _, tc := range []struct {
		name          string
		err           error
		first, beside reply
	}{
		{"the ledger cannot be written", errors.Join(ErrInstall, errors.New("disk full")), replyStop, replyStop},
		{"the swap fails", ledger.ErrSwap, replyStop, replyStop},
		{"another block at the trusted height", pending(ErrAnotherRoot), replyFault, replyFault},
		{"another block, reported directly", ErrAnotherRoot, replyFault, replyFault},
		{"unknown rules", ErrUpgrade, replyStop, replySettled},
		{"the trusted block refused", ErrRoot, replyStop, replyStop},
		{"the trusting period passed", ErrExpired, replyStop, replyStop},
		{"a diverged state", ErrDiverged, replyStop, replyStop},
		{"conflicting headers", ErrConflict, replyStop, replyStop},
		{"an old block", ErrOld, replyStop, replyStop},
		{"stranded", ErrStranded, replyStop, replyStop},
		{"a broken ledger", ledger.ErrBroken, replyStop, replyStop},
		{"blocks ahead of the clock", pending(ErrAhead), replyStop, replyStop},
		{"no snapshot", ErrNoSnapshot, replyAbsent, replyAbsent},
		{"too large", ErrLarge, replyAbsent, replyAbsent},
		{"too long", ErrTooLong, replyFault, replyFault},
		{"does not decode", ErrAnswer, replyFault, replyFault},
		{"blocks that do not verify", ErrSource, replyFault, replyFault},
		{"blocks that do not verify while climbing", pending(ErrSource), replyFault, replyFault},
		{"a snapshot that does not check", errors.Join(errCheck, ErrSnapshotHead), replyFault, replyFault},
		{"removed between pieces", ErrSnapshotGone, replyAgain, replyAgain},
		{"blocks below the anchor's base", ErrBelowBase, replyAgain, replyAgain},
		{"behind the trusted block", ErrPending, replyAgain, replyAgain},
		{"busy", errors.New("snapstart: snapshot: 429 Too Many Requests"), replyAgain, replyAgain},
		{"cut off", io.ErrUnexpectedEOF, replyAgain, replyAgain},
		{"no bytes within the timeout", ErrIdle, replyQuiet, replyQuiet},
		{"down", errDown, replyQuiet, replyQuiet},
		{"silent while climbing", pending(errDown), replyQuiet, replyQuiet},
	} {
		if got := kind(tc.err, false); got != tc.first {
			t.Errorf("%s, first start: %d, want %d", tc.name, got, tc.first)
		}
		if got := kind(tc.err, true); got != tc.beside {
			t.Errorf("%s, beside: %d, want %d", tc.name, got, tc.beside)
		}
	}
}

func TestHTTPPieceIdle(t *testing.T) {
	const timeout = 200 * time.Millisecond
	data := make([]byte, 64)
	for i := range data {
		data[i] = byte(i)
	}
	body := pieceBody(7, 100, data)
	for _, tc := range []struct {
		name  string
		step  time.Duration
		stall int
		abort bool
		max   int64
		want  error
		got   int
	}{
		{"slower than the timeout in all, never idle", 40 * time.Millisecond, -1, false, 1 << 10, nil, 64},
		{"idle in the middle", 0, len(body) - 20, false, 1 << 10, ErrIdle, 64 - 20},
		{"idle in the head", 0, 3, false, 1 << 10, ErrIdle, 0},
		{"cut in the middle", 0, len(body) - 20, true, 1 << 10, io.ErrUnexpectedEOF, 64 - 20},
		{"declared longer than taken", 0, -1, false, 32, ErrTooLong, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				f := w.(http.Flusher)
				for i := range body {
					if i == tc.stall {
						f.Flush()
						if tc.abort {
							panic(http.ErrAbortHandler)
						}
						<-done
						return
					}
					w.Write(body[i : i+1])
					if tc.step > 0 && i%8 == 7 {
						f.Flush()
						time.Sleep(tc.step)
					}
				}
			}))
			defer srv.Close()
			defer close(done)
			hb, err := NewHTTPBlocks(srv.URL, srv.Client(), timeout, tc.max)
			if err != nil {
				t.Fatal(err)
			}
			p, err := hb.Piece(ctx, 9, 0, 0)
			if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			if tc.got == 0 && len(p.Data) != 0 || tc.got > 0 && (p.Height != 7 || p.Size != 100 || len(p.Data) != tc.got || string(p.Data) != string(data[:tc.got])) {
				t.Fatalf("%d %d %d bytes", p.Height, p.Size, len(p.Data))
			}
		})
	}
}

func TestHTTPPieceWithoutLength(t *testing.T) {
	data := []byte("abcdefgh")
	for _, tc := range []struct {
		name  string
		body  []byte
		stall bool
		max   int64
		want  error
	}{
		{"a piece", pieceBody(7, 10, data), false, 64, nil},
		{"longer than taken", pieceBody(7, 100, make([]byte, 64)), false, 64, ErrTooLong},
		{"silent", pieceBody(7, 10, data), true, 64, ErrIdle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			done := make(chan struct{})
			var length string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				f := w.(http.Flusher)
				w.WriteHeader(http.StatusOK)
				f.Flush()
				w.Write(tc.body[:4])
				f.Flush()
				if tc.stall {
					<-done
					return
				}
				w.Write(tc.body[4:])
			}))
			defer srv.Close()
			defer close(done)
			client := srv.Client()
			client.Transport.(*http.Transport).DisableCompression = true
			hb, err := NewHTTPBlocks(srv.URL, &http.Client{Transport: &lengthSeen{rt: client.Transport, length: &length}}, 200*time.Millisecond, tc.max)
			if err != nil {
				t.Fatal(err)
			}
			p, err := hb.Piece(ctx, 9, 0, 0)
			if length != "-1" {
				t.Fatalf("the answer had a length: %s", length)
			}
			if tc.want == nil && (err != nil || string(p.Data) != string(data)) || tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("%q %v, want %v", p.Data, err, tc.want)
			}
		})
	}
}

type lengthSeen struct {
	rt     http.RoundTripper
	length *string
}

func (l *lengthSeen) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := l.rt.RoundTrip(r)
	if err == nil {
		*l.length = strconv.FormatInt(res.ContentLength, 10)
	}
	return res, err
}

func TestBootBesideHalfBudgetOnlyWithAnotherAnchor(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	file := c.snapshotAt(at, 0)
	c.quiet(2)
	whole, half := 0, 0
	for range 40 {
		var log []int
		slow := c.cutting(file, at, 1)
		slow.delay, slow.name, slow.log = 2500*time.Microsecond, 1, &log
		none := &cutSource{snapSource: &snapSource{source: &source{c: c}}, name: 2, log: &log}
		b, dir := c.boot(t, c.trust(c.top), slow, none)
		b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 4, 20*time.Millisecond, time.Millisecond, 2*time.Millisecond
		c.below(t, dir, 3)
		bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err := b.Run(bounded)
		cancel()
		all := b.Round * (1 + 2 + 4 + 8)
		if !errors.Is(err, ErrSlow) && !errors.Is(err, ErrBusy) || b.spent[1] != replyAbsent {
			t.Fatalf("an anchor that never finishes beside one without a snapshot: %v, %v", err, b.spent)
		}
		if log[0] == 2 {
			whole++
			if b.used[0] < all*3/4 {
				t.Fatalf("a slow anchor asked after the one without a snapshot did not get the whole budget: %v of %v", b.used[0], all)
			}
		} else {
			half++
			if !errors.Is(err, ErrSlow) || b.used[0] < all/2 || b.used[0] >= all*3/4 {
				t.Fatalf("a slow anchor asked before the other one: %v after %v of %v", err, b.used[0], all)
			}
		}
		if whole > 0 && half > 0 {
			return
		}
	}
	t.Fatalf("one order of the anchors never came: %d asked after the other, %d before", whole, half)
}

func TestBootPausesBetweenCuts(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	src := c.cutting(file, at, 1)
	b, _ := c.boot(t, c.trust(c.top), src)
	b.Round, b.Pause, b.Longest = time.Minute, 20*time.Millisecond, 40*time.Millisecond
	bounded, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	b.Run(bounded)
	if len(src.offs) > 20 {
		t.Fatalf("an anchor that cuts after every byte was asked %d times in 300 ms", len(src.offs))
	}
}

type stingySource struct {
	*snapSource
	calls, bytes int
}

func (s *stingySource) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	s.calls++
	if err := ctx.Err(); err != nil {
		return Piece{}, err
	}
	if s.calls%4 != 1 {
		return Piece{}, ErrIdle
	}
	p, err := s.snapSource.Piece(ctx, below, height, off)
	if err != nil {
		return p, err
	}
	p.Data = p.Data[:1]
	s.bytes++
	return p, io.ErrUnexpectedEOF
}

type afterSource struct {
	*snapSource
	first *stingySource
	calls int
}

func (s *afterSource) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	s.calls++
	if s.first.calls == 0 {
		return Piece{}, errDown
	}
	return s.snapSource.Piece(ctx, below, height, off)
}

func TestBootStingyOwnerIsBounded(t *testing.T) {
	c := busyChain(t)
	at := c.top - 3
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	for _, beside := range []bool{false, true} {
		stingy := &stingySource{snapSource: &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20}}
		honest := &afterSource{snapSource: &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20}, first: stingy}
		b, dir := c.boot(t, c.trust(c.top), stingy, honest)
		b.Round, b.Pause, b.Longest = 20*time.Millisecond, time.Millisecond, 2*time.Millisecond
		if beside {
			b.Beside, b.Rounds = true, 4
			c.below(t, dir, 3)
		}
		bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, err := b.Run(bounded)
		cancel()
		if err != nil || b.spent[0] != replyFault {
			t.Fatalf("beside %v: an owner that sends a byte every fourth call: %v; it sent %d bytes in %d calls, used %v of %v; the honest anchor was asked %d times", beside, err, stingy.bytes, stingy.calls, b.used[0], b.budget(), honest.calls)
		}
		c.same(t, opened(t, dir))
	}
}
