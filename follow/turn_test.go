package follow

import (
	"context"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"
)

var (
	errStalled = fmt.Errorf("snapstart: no byte from the anchor: %w", context.DeadlineExceeded)
	errTooMany = errors.New("snapstart: snapshot: 429 Too Many Requests")
)

type turnSource struct {
	*snapSource
	cut    int
	cutErr error
	delay  time.Duration
	reply  func(call int) error
	calls  int
	bytes  int
}

func (s *turnSource) Piece(ctx context.Context, below, height, off uint64) (Piece, error) {
	s.calls++
	if err := ctx.Err(); err != nil {
		return Piece{}, err
	}
	if s.delay > 0 {
		if err := sleep(ctx, s.delay); err != nil {
			return Piece{}, err
		}
	}
	if s.reply != nil {
		if err := s.reply(s.calls); err != nil {
			return Piece{}, err
		}
	}
	p, err := s.snapSource.Piece(ctx, below, height, off)
	if err != nil || s.cut == 0 || len(p.Data) <= s.cut {
		s.bytes += len(p.Data)
		return p, err
	}
	p.Data = p.Data[:s.cut]
	s.bytes += s.cut
	return p, s.cutErr
}

func (c *testChain) turnSource(file []byte, at int64, cut int, cutErr error) *turnSource {
	return &turnSource{snapSource: &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 1 << 20}, cut: cut, cutErr: cutErr}
}

type turnShape struct {
	name   string
	beside bool
	once   bool
}

var turnShapes = []turnShape{{name: "first start"}, {name: "one round", once: true}, {name: "beside", beside: true}}

type outcome string

const (
	gotSnapshot outcome = "snapshot"
	gotBusy     outcome = "busy"
	gotFinal    outcome = "final"
	gotStuck    outcome = "stuck"
)

func (c *testChain) runTurn(t *testing.T, shape turnShape, round time.Duration, file []byte, sources ...SnapshotSource) (outcome, error) {
	t.Helper()
	b, dir := c.boot(t, c.trust(c.top), sources...)
	b.Round, b.Pause, b.Longest = round, time.Millisecond, 2*time.Millisecond
	if shape.once {
		b.Pause, b.Longest = 0, 0
	}
	if shape.beside {
		b.Beside, b.Rounds = true, 4
		c.below(t, dir, 3)
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, err := b.Run(bounded)
	switch {
	case bounded.Err() != nil:
		return gotStuck, err
	case err == nil:
		c.same(t, opened(t, dir))
		return gotSnapshot, nil
	case errors.Is(err, ErrBusy):
		return gotBusy, err
	}
	return gotFinal, err
}

func TestBootTurns(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	file := c.snapshotAt(at, 0)
	c.quiet(2)
	sixth := len(file)/6 + 1
	honest := func() SnapshotSource { return c.turnSource(file, at, 0, nil) }
	all := func(o outcome) [3]outcome { return [3]outcome{o, o, o} }
	slow := func() SnapshotSource {
		s := c.turnSource(file, at, sixth, nil)
		s.delay = 70 * time.Millisecond
		return s
	}
	for _, sc := range []struct {
		name    string
		round   time.Duration
		sources func() []SnapshotSource
		want    [3]outcome
		also    [3]outcome
	}{
		{"two slow anchors that cut every reply", time.Second, func() []SnapshotSource {
			return []SnapshotSource{c.turnSource(file, at, sixth, errStalled), c.turnSource(file, at, sixth, io.ErrUnexpectedEOF)}
		}, all(gotSnapshot), [3]outcome{}},
		{"a single anchor that cuts every reply", time.Second, func() []SnapshotSource {
			return []SnapshotSource{c.turnSource(file, at, sixth, errStalled)}
		}, all(gotSnapshot), [3]outcome{}},
		{"one anchor without a snapshot and a silent one", 20 * time.Millisecond, func() []SnapshotSource {
			return []SnapshotSource{&snapSource{source: &source{c: c}}, &snapSource{source: &source{c: c, err: errDown}, err: errDown}}
		}, [3]outcome{gotFinal, gotFinal, gotBusy}, [3]outcome{}},
		{"a trickling anchor and an honest one", 100 * time.Millisecond, func() []SnapshotSource {
			trickle := c.turnSource(file, at, 1, nil)
			trickle.delay = 2 * time.Millisecond
			return []SnapshotSource{trickle, honest()}
		}, all(gotSnapshot), [3]outcome{1: gotBusy}},
		{"two flaky anchors that stall every other call", time.Second, func() []SnapshotSource {
			a, other := c.turnSource(file, at, sixth, io.ErrUnexpectedEOF), c.turnSource(file, at, sixth, io.ErrUnexpectedEOF)
			a.reply = func(n int) error {
				if n%2 == 0 {
					return errStalled
				}
				return nil
			}
			other.reply = a.reply
			return []SnapshotSource{a, other}
		}, all(gotSnapshot), [3]outcome{}},
		{"a stingy anchor and an honest one", 100 * time.Millisecond, func() []SnapshotSource {
			stingy := c.turnSource(file, at, 1, io.ErrUnexpectedEOF)
			stingy.reply = func(n int) error {
				if n%4 != 1 {
					return errStalled
				}
				return nil
			}
			return []SnapshotSource{stingy, honest()}
		}, all(gotSnapshot), [3]outcome{1: gotBusy}},
		{"an anchor cut once, then busy, and an honest one", time.Second, func() []SnapshotSource {
			once := c.turnSource(file, at, len(file)/2, io.ErrUnexpectedEOF)
			once.reply = func(n int) error {
				if n > 1 {
					return errTooMany
				}
				return nil
			}
			return []SnapshotSource{once, honest()}
		}, all(gotSnapshot), [3]outcome{}},
		{"both anchors cut", time.Second, func() []SnapshotSource {
			return []SnapshotSource{c.turnSource(file, at, len(file)/2, io.ErrUnexpectedEOF), c.turnSource(file, at, len(file)/2, io.ErrUnexpectedEOF)}
		}, all(gotSnapshot), [3]outcome{}},
		{"an anchor that sends a byte then refuses four times, and an honest one", time.Second, func() []SnapshotSource {
			burner := c.turnSource(file, at, 1, io.ErrUnexpectedEOF)
			burner.reply = func(n int) error {
				if n%5 != 1 {
					return errTooMany
				}
				return nil
			}
			return []SnapshotSource{burner, honest()}
		}, all(gotSnapshot), [3]outcome{}},
		{"a slow anchor and an unreachable one", 600 * time.Millisecond, func() []SnapshotSource {
			return []SnapshotSource{slow(), &snapSource{source: &source{c: c, err: errDown}, err: errDown}}
		}, all(gotSnapshot), [3]outcome{}},
		{"two slow anchors", 600 * time.Millisecond, func() []SnapshotSource {
			return []SnapshotSource{slow(), slow()}
		}, all(gotSnapshot), [3]outcome{}},
	} {
		for k, shape := range turnShapes {
			t.Run(sc.name+"/"+shape.name, func(t *testing.T) {
				for range 6 {
					start := time.Now()
					got, err := c.runTurn(t, shape, sc.round, file, sc.sources()...)
					t.Logf("%s after %v: %v", got, time.Since(start).Round(time.Millisecond), err)
					if got != sc.want[k] && got != sc.also[k] {
						t.Fatalf("%s, want %s: %v", got, sc.want[k], err)
					}
				}
			})
		}
	}
}
