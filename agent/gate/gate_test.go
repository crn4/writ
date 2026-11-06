package gate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var (
	ctx     = context.Background()
	chainID = []byte("writ-test")
	params  = fresh.Params{TTL: 60, Slack: 10}
)

type clock struct {
	now  uint64
	boot fresh.BootID
}

func (c *clock) Seconds() (uint64, error)    { return c.now, nil }
func (c *clock) Boot() (fresh.BootID, error) { return c.boot, nil }

type anchor struct {
	key    sig.PrivateKey
	id     op.KeyID
	head   *fresh.Head
	silent bool
}

func (a *anchor) Ask(_ context.Context, req []byte) ([]byte, error) {
	if a.silent {
		return nil, errors.New("down")
	}
	nonce, err := fresh.DecodeRequest(req)
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte{byte(a.head.Height)})
	r := fresh.Response{Anchor: a.id, Height: a.head.Height, HeaderHash: hash}
	if r.Sig, err = a.key.Sign(rand.Reader, fresh.AppendMessage(nil, chainID, &nonce, &hash)); err != nil {
		return nil, err
	}
	return r.Append(nil), nil
}

type world struct {
	head    fresh.Head
	anchors []*anchor
	set     []fresh.Anchor
	clock   *clock
	wall    time.Time
	path    string
	settle  func(uint64)
}

func newWorld(t *testing.T) *world {
	w := &world{head: fresh.Head{Height: 10, Time: 1_800_000_000}, clock: &clock{now: 100, boot: fresh.BootID{1}},
		wall: time.Unix(1_800_000_000-5, 0), path: filepath.Join(t.TempDir(), "fresh")}
	for i := range 4 {
		s := sha256.Sum256([]byte{byte(i)})
		k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
		if err != nil {
			t.Fatal(err)
		}
		p := k.Public()
		pk, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
		a := &anchor{key: k, id: pk.ID(), head: &w.head}
		w.anchors = append(w.anchors, a)
		w.set = append(w.set, fresh.Anchor{ID: a.id, Key: p})
	}
	return w
}

func (w *world) check(height uint64, hash [32]byte) (fresh.Head, error) {
	if height != w.head.Height || hash != sha256.Sum256([]byte{byte(height)}) {
		return fresh.Head{}, errors.New("unverified")
	}
	if w.settle != nil {
		w.settle(height)
	}
	return w.head, nil
}

func (w *world) gate(t *testing.T) *Gate {
	t.Helper()
	var es []Endpoint
	for _, a := range w.anchors {
		es = append(es, a)
	}
	g, err := New(Config{ChainID: chainID, Params: params, Timeout: time.Second, SavePath: w.path}, es, w.check, w.clock,
		func() time.Time { return w.wall })
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (w *world) advance(seconds uint64) {
	w.clock.now += seconds
	w.wall = w.wall.Add(time.Duration(seconds) * time.Second)
	w.head.Height++
	w.head.Time += seconds
}

func round(t *testing.T, g *Gate, w *world, applied uint64) bool {
	t.Helper()
	ok, err := g.Round(ctx, w.set, func() uint64 { return applied })
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestFreshAfterAReplacingRound(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	if g.Fresh() || !g.Due(0) {
		t.Fatal("a new node is fresh")
	}
	if !round(t, g, w, w.head.Height) || !g.Fresh() {
		t.Fatal("the first round of a new node is not fresh by the wall clock")
	}
	if g.Now() != time.Unix(int64(w.head.Time), 0) {
		t.Fatalf("now after the first round: %v", g.Now())
	}
	w.advance(params.TTL / 2)
	if g.Now() != time.Unix(int64(w.head.Time), 0) {
		t.Fatalf("now does not follow the later of the projection and the wall clock while the saved round is unchecked: %v", g.Now())
	}
	if !round(t, g, w, w.head.Height) || !g.Fresh() {
		t.Fatal("a replacing round did not keep the node fresh")
	}
	w.clock.now += 7
	if g.Now() != time.Unix(int64(w.head.Time+7), 0) {
		t.Fatalf("now does not follow the continuous clock from a checked round: %v", g.Now())
	}
	w.clock.now += params.TTL - 7
	if g.Fresh() {
		t.Fatal("fresh past TTL")
	}
}

func TestFirstRoundWithTheClockAhead(t *testing.T) {
	w := newWorld(t)
	w.wall = time.Unix(int64(w.head.Time+params.Slack+1), 0)
	g := w.gate(t)
	if !round(t, g, w, w.head.Height) || g.Fresh() {
		t.Fatal("fresh on the first round with the wall clock ahead")
	}
	w.advance(params.TTL / 2)
	if !round(t, g, w, w.head.Height) || !g.Fresh() {
		t.Fatal("not fresh after the replacing round")
	}
}

func (w *world) freshGate(t *testing.T) *Gate {
	t.Helper()
	g := w.gate(t)
	round(t, g, w, w.head.Height)
	w.advance(params.TTL / 2)
	round(t, g, w, w.head.Height)
	if !g.Fresh() {
		t.Fatal("not fresh")
	}
	return g
}

func TestRoundsThatFail(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(w *world) uint64
	}{
		{"no quorum", func(w *world) uint64 {
			w.anchors[0].silent, w.anchors[1].silent = true, true
			return w.head.Height
		}},
		{"log behind the head", func(w *world) uint64 { return w.head.Height - 1 }},
		{"chain not advancing", func(w *world) uint64 {
			w.head.Height--
			return w.head.Height
		}},
		{"block time frozen", func(w *world) uint64 {
			w.head.Time -= params.TTL / 2
			return w.head.Height
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			g := w.freshGate(t)
			w.advance(params.TTL / 2)
			applied := c.setup(w)
			if round(t, g, w, applied) {
				t.Fatal("the round passed")
			}
			w.clock.now += params.TTL / 2
			if g.Fresh() {
				t.Fatal("fresh a TTL after the last passed round")
			}
		})
	}
}

func TestRebootAndRestart(t *testing.T) {
	w := newWorld(t)
	w.freshGate(t)
	restarted := w.gate(t)
	if restarted.Fresh() {
		t.Fatal("fresh right after a restart")
	}
	w.advance(params.TTL / 2)
	if !round(t, restarted, w, w.head.Height) || !restarted.Fresh() {
		t.Fatal("the saved round was lost on restart")
	}
	w.clock.boot, w.clock.now = fresh.BootID{2}, 3
	if restarted.Fresh() {
		t.Fatal("fresh after a reboot")
	}
	honest := w.wall
	w.wall = time.Unix(42, 0)
	if restarted.Now() != time.Unix(int64(w.head.Time), 0) {
		t.Fatalf("now after a reboot with the wall clock behind the saved round: %v", restarted.Now())
	}
	w.wall = honest
	rebooted := w.gate(t)
	w.head.Height++
	if !round(t, rebooted, w, w.head.Height) || !rebooted.Fresh() {
		t.Fatal("not fresh on the first round after a reboot")
	}
	w.clock.boot, w.clock.now = fresh.BootID{3}, 3
	twice := w.gate(t)
	w.head.Height++
	if !round(t, twice, w, w.head.Height) || twice.Fresh() {
		t.Fatal("a second wall grant without a checked round between")
	}
}

func TestDamagedSaveStartsWithoutTheSavedRound(t *testing.T) {
	w := newWorld(t)
	w.freshGate(t)
	if err := os.WriteFile(w.path, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	g := w.gate(t)
	if !g.Damaged() || g.Fresh() || g.Now() != w.wall {
		t.Fatal("a damaged saved round was used")
	}
	w.advance(params.TTL / 2)
	w.wall = time.Unix(int64(w.head.Time+params.Slack+1), 0)
	if !round(t, g, w, w.head.Height) || g.Fresh() {
		t.Fatal("the first round after a damaged save granted freshness with the wall clock ahead")
	}
}

func TestUnsavedWallRoundGrantsNothing(t *testing.T) {
	w := newWorld(t)
	w.freshGate(t)
	dir := filepath.Dir(w.path)
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	for i := range 3 {
		w.clock.boot, w.clock.now = fresh.BootID{2}, 3+uint64(i)*params.TTL
		g := w.gate(t)
		w.head.Height++
		if ok, err := g.Round(ctx, w.set, func() uint64 { return w.head.Height }); !ok || err == nil || g.Fresh() {
			t.Fatalf("process %d: a wall-checked round that was not written: %v %v fresh %v", i, ok, err, g.Fresh())
		}
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	g := w.gate(t)
	w.head.Height++
	if !round(t, g, w, w.head.Height) || !g.Fresh() {
		t.Fatal("not fresh once the round is written")
	}
}

func TestOldFirstBlockAfterAReboot(t *testing.T) {
	w := newWorld(t)
	w.freshGate(t)
	w.clock.boot, w.clock.now = fresh.BootID{2}, 3
	w.wall = w.wall.Add(66 * time.Second)
	g := w.gate(t)
	w.head.Height++
	if !round(t, g, w, w.head.Height) || g.Fresh() {
		t.Fatal("fresh on a block 66 s old")
	}
	if g.Now() != w.wall {
		t.Fatalf("now %v pinned by the old block, wall %v", g.Now(), w.wall)
	}
	if g.Due(w.head.Height) || !g.Due(w.head.Height+1) {
		t.Fatal("the round after an old first block is not retried at the next block")
	}
	w.clock.now++
	w.wall = w.wall.Add(time.Second)
	w.head.Height++
	w.head.Time = uint64(w.wall.Unix())
	if !round(t, g, w, w.head.Height) || !g.Fresh() {
		t.Fatal("not fresh on the next block")
	}
	w.clock.now += 5
	w.wall = w.wall.Add(5 * time.Second)
	restarted := w.gate(t)
	w.head.Height++
	w.head.Time = uint64(w.wall.Unix())
	if !round(t, restarted, w, w.head.Height) || !restarted.Fresh() {
		t.Fatal("not fresh on the first round after a restart")
	}
	w.clock.now += params.TTL - 5
	if restarted.Fresh() {
		t.Fatal("fresh past TTL after the round saved on this boot")
	}
}

func TestWallBehindAfterAReboot(t *testing.T) {
	w := newWorld(t)
	w.freshGate(t)
	w.clock.boot, w.clock.now = fresh.BootID{2}, 3
	w.wall = w.wall.Add(-65 * time.Second)
	g := w.gate(t)
	w.head.Height++
	w.head.Time += 5
	if !round(t, g, w, w.head.Height) || !g.Fresh() {
		t.Fatal("not fresh on the first round with the wall clock behind")
	}
	for range 3 {
		w.advance(params.TTL / 2)
		if g.Now() != time.Unix(int64(w.head.Time), 0) {
			t.Fatalf("now %v does not follow the continuous clock with the wall clock behind (head %d)", g.Now(), w.head.Time)
		}
		if !round(t, g, w, w.head.Height) || !g.Fresh() {
			t.Fatal("a later round of the boot failed with the wall clock behind")
		}
	}
}

func TestFailedRoundWaitsForABlock(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	behind := w.head.Height - 1
	if round(t, g, w, behind) {
		t.Fatal("a round passed while the node lags the head")
	}
	if g.Due(behind) {
		t.Fatal("a failed round is retried before the next block")
	}
	if !g.Due(behind + 1) {
		t.Fatal("a failed round is not retried after the next block")
	}
	w.advance(params.TTL / 2)
	if !g.Due(behind) {
		t.Fatal("the scheduled round is not due")
	}
}

func TestRoundReadsTheHeightAfterTheChecks(t *testing.T) {
	w := newWorld(t)
	g := w.freshGate(t)
	w.advance(params.TTL / 2)
	applied := w.head.Height - 1
	w.settle = func(h uint64) { applied = max(applied, h) }
	if ok, err := g.Round(ctx, w.set, func() uint64 { return applied }); err != nil || !ok {
		t.Fatalf("a head the checks settled: %v %v", ok, err)
	}
	w.advance(params.TTL / 2)
	w.settle = nil
	if ok, err := g.Round(ctx, w.set, func() uint64 { return applied }); err != nil || ok {
		t.Fatalf("a head past the ledger: %v %v", ok, err)
	}
}

func TestLeftAndLastRound(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	ttl := time.Duration(params.TTL) * time.Second
	if at, ok := g.LastRound(); g.Left() != 0 || !at.IsZero() || ok {
		t.Fatal("a new node has time left or a round")
	}
	round(t, g, w, w.head.Height)
	for _, c := range []struct {
		name string
		step func()
		left time.Duration
	}{
		{"after the round", func() {}, ttl},
		{"seven seconds on", func() { w.clock.now += 7 }, ttl - 7*time.Second},
		{"last second", func() { w.clock.now += params.TTL - 8 }, time.Second},
		{"past the TTL", func() { w.clock.now++ }, 0},
		{"another boot", func() { w.clock.now -= 30; w.clock.boot = fresh.BootID{2} }, 0},
	} {
		c.step()
		if got := g.Left(); got != c.left {
			t.Fatalf("%s: left %v, want %v", c.name, got, c.left)
		}
	}
	if at, ok := g.LastRound(); !ok || !at.Equal(w.wall) {
		t.Fatalf("last round %v %v", at, ok)
	}
	for _, a := range w.anchors {
		a.silent = true
	}
	w.wall = w.wall.Add(time.Minute)
	round(t, g, w, w.head.Height)
	if at, ok := g.LastRound(); ok || !at.Equal(w.wall) {
		t.Fatalf("a failed round is reported as %v %v", at, ok)
	}
}
