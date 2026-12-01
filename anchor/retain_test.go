package anchor

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func TestRetentionTimeline(t *testing.T) {
	const day, window = 86400, 30 * 86400
	for _, c := range []struct {
		name    string
		perDay  int
		days    int
		keep    int
		window  uint64
		maxKept int
	}{
		{"one snapshot a day", 1, 100, 2, window, 4},
		{"bursts of five a day", 5, 100, 2, window, 4},
		{"three fresh", 1, 100, 3, window, 5},
		{"retention off", 1, 100, 2, 0, 2},
	} {
		var files []held
		var lastOld int64
		h := int64(0)
		for d := 1; d <= c.days; d++ {
			for k := 0; k < c.perDay; k++ {
				h++
				now := uint64(d*day + k*60)
				before := slices.Clone(files)
				files = append(files, held{height: h, time: now, cum: -1})
				kept, old, _ := retention(files, c.keep, c.window, 0, 0)
				for _, f := range kept {
					if f.height != h && !slices.Contains(before, f) {
						t.Fatalf("%s: day %d: %d came back", c.name, d, f.height)
					}
				}
				if len(kept) > c.maxKept {
					t.Fatalf("%s: day %d: %d files kept", c.name, d, len(kept))
				}
				if old < lastOld {
					t.Fatalf("%s: day %d: the old snapshot went back from %d to %d", c.name, d, lastOld, old)
				}
				if c.window == 0 {
					if old != 0 {
						t.Fatalf("%s: an old snapshot with retention off", c.name)
					}
				} else if now >= uint64(day)+c.window+uint64(day) {
					i := slices.IndexFunc(kept, func(f held) bool { return f.height == old })
					if old == 0 || i < 0 {
						t.Fatalf("%s: day %d: no old snapshot", c.name, d)
					}
					if age := now - kept[i].time; age < c.window || age >= 2*c.window {
						t.Fatalf("%s: day %d: the old snapshot is %d days old", c.name, d, age/day)
					}
					if kept[0].height != old {
						t.Fatalf("%s: day %d: a file older than the old snapshot is kept", c.name, d)
					}
				}
				lastOld = old
				files = kept
			}
		}
	}
}

type logBlocks struct {
	w     *testNet
	shift int64
}

func (b logBlocks) Base() int64   { return 1 }
func (b logBlocks) Height() int64 { return int64(len(b.w.log)) }
func (b logBlocks) LoadBlockMeta(int64) *types.BlockMeta {
	return nil
}
func (b logBlocks) LoadBlockCommit(int64) *types.Commit { return nil }
func (b logBlocks) LoadSeenCommit(int64) *types.Commit  { return nil }
func (b logBlocks) LoadBlock(h int64) *types.Block {
	if h < 1 || h > int64(len(b.w.log)) {
		return nil
	}
	r := b.w.log[h-1]
	at := r.at
	if b.shift != 0 && h == int64(len(b.w.log))-1 {
		at = at.Add(time.Duration(b.shift) * time.Second)
	}
	txs := make(types.Txs, len(r.txs))
	for i, tx := range r.txs {
		txs[i] = tx
	}
	return &types.Block{Header: types.Header{Height: h, Time: at}, Data: types.Data{Txs: txs}}
}

type retainLog struct {
	errs []error
	ok   int
}

func retainNet(t *testing.T, retain bool, shift int64) (*testNet, *retainLog) {
	t.Helper()
	return retainOn(t, newNet(t, 4), retain, shift)
}

func retainOn(t *testing.T, w *testNet, retain bool, shift int64) (*testNet, *retainLog) {
	t.Helper()
	floor := retainFloor
	retainFloor = 1
	t.Cleanup(func() { retainFloor = floor })
	w.app.cfg.Retain, w.app.cfg.RetainSeconds, w.app.cfg.SnapshotSeconds = retain, 60, 60
	w.app.blocks = logBlocks{w: w, shift: shift}
	log := &retainLog{}
	w.app.snaps.onResult = func(_ int64, _ time.Duration, err error) {
		if err != nil {
			log.errs = append(log.errs, err)
		}
	}
	w.app.onRetain = func(_, _ int64, _ time.Duration, err error) {
		if err != nil {
			log.errs = append(log.errs, err)
		} else {
			log.ok++
		}
	}
	return w, log
}

func (w *testNet) retainBlocks(n int) {
	w.t.Helper()
	for range n {
		w.blocks(1)
		w.app.rebuilds.Wait()
	}
}

func (w *testNet) retainHeight() int64 {
	w.t.Helper()
	res, err := w.app.Commit(context.Background(), nil)
	if err != nil {
		w.t.Fatal(err)
	}
	return res.RetainHeight
}

func (w *testNet) baseAge(h int64) uint64 {
	w.t.Helper()
	if !slices.ContainsFunc(w.app.store.good, func(x held) bool { return x.height == h }) {
		w.t.Fatalf("no snapshot at the retain height %d: %v", h, w.app.store.good)
	}
	newest := w.app.store.Newest()
	return uint64(w.log[newest-1].at.Unix() - w.log[h-1].at.Unix())
}

func TestRetainAfterCheck(t *testing.T) {
	w, log := retainNet(t, true, 0)
	w.retainBlocks(32)
	if len(log.errs) != 0 || log.ok == 0 {
		t.Fatalf("checks: %d ok, errors %v", log.ok, log.errs)
	}
	h := w.retainHeight()
	if h == 0 || h > w.app.checked.Load() || h != w.app.store.Oldest() {
		t.Fatalf("retain height %d, checked %d, oldest kept %d", h, w.app.checked.Load(), w.app.store.Oldest())
	}
	if age := w.baseAge(h); age < 60 || age >= 120 {
		t.Fatalf("the base is %d s old", age)
	}
}

func TestRetainNothingOnMismatch(t *testing.T) {
	w, log := retainNet(t, true, 1)
	w.retainBlocks(30)
	mismatch := 0
	for _, err := range log.errs {
		if !errors.Is(err, ErrRetainMismatch) {
			t.Fatalf("another failure: %v", err)
		}
		mismatch++
	}
	if mismatch == 0 || log.ok != 0 || w.retainHeight() != 0 || w.app.checked.Load() != 0 {
		t.Fatalf("%d mismatches, %d checks passed, retain height %d", mismatch, log.ok, w.retainHeight())
	}
}

func TestRetainOff(t *testing.T) {
	w, log := retainNet(t, false, 0)
	w.retainBlocks(30)
	if len(log.errs) != 0 || log.ok != 0 {
		t.Fatalf("checks with retention off: %d, %v", log.ok, log.errs)
	}
	if h := w.retainHeight(); h != 0 || len(w.app.store.good) != w.app.cfg.SnapshotKeep {
		t.Fatalf("retain height %d, %d files", h, len(w.app.store.good))
	}
}

func TestRetainAfterARestart(t *testing.T) {
	w, _ := retainNet(t, true, 0)
	w.retainBlocks(30)
	if w.app.snaps.last != w.app.height {
		t.Fatalf("the restart needs a snapshot at the head %d, the last is %d", w.app.height, w.app.snaps.last)
	}
	a, err := New(w.app.verify, w.app.cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.clock, a.blocks = w.app.clock, logBlocks{w: w}
	a.snaps.onResult = w.app.snaps.onResult
	w.app = a
	if err := a.retainAtStart(); err != nil {
		t.Fatal(err)
	}
	a.rebuilds.Wait()
	if a.checked.Load() == 0 {
		t.Fatal("nothing checked at start")
	}
	if age := w.baseAge(a.checked.Load()); age < 60 {
		t.Fatalf("the base checked at start is only %d s old", age)
	}
	w.retainBlocks(6)
	h := w.retainHeight()
	if h == 0 || h > a.checked.Load() || h > a.store.Oldest() {
		t.Fatalf("after a restart: retain %d, checked %d, oldest %d", h, a.checked.Load(), a.store.Oldest())
	}
	if age := w.baseAge(h); age < 60 || age >= 120 {
		t.Fatalf("after a restart the base is %d s old", age)
	}
}

func (w *testNet) grants(n int) {
	w.t.Helper()
	for range n {
		k := key(w.t, fmt.Sprintf("grant %d", len(w.log)))
		w.mustBlock(w.grant(&k, w.app.s.LastCounter(state.NoKey)+1))
		w.app.rebuilds.Wait()
	}
}

func TestRetainOverAnAnchorChange(t *testing.T) {
	for _, after := range []int{10, 14, 18, 22} {
		w, log := retainOn(t, rules1Net(t, 1), true, 0)
		w.app.cfg.SnapshotOps = 1
		w.grants(after)
		b := addressed(t, "b", testEndpoint(2, 26660))
		w.mustBlock(w.anchorSetUntil(w.time+100, nil, []op.Anchor{b.op()}, w.app.s.LastCounter(state.NoKey)+1, &b.freshness))
		w.app.rebuilds.Wait()
		w.grants(14)
		if len(log.errs) != 0 || log.ok == 0 {
			t.Fatalf("an AnchorSet after %d blocks: %d checks, errors %v", after, log.ok, log.errs)
		}
	}
}

func TestRetainKeepsTheCheckedBaseOnMismatch(t *testing.T) {
	w, log := retainNet(t, true, 0)
	w.retainBlocks(30)
	base := w.app.checked.Load()
	if base == 0 {
		t.Fatal("no base checked")
	}
	w.app.blocks = logBlocks{w: w, shift: 1}
	log.errs = nil
	w.retainBlocks(12)
	if len(log.errs) == 0 || !errors.Is(log.errs[0], ErrRetainMismatch) || w.app.checked.Load() != base {
		t.Fatalf("errors %v, checked %d, was %d", log.errs, w.app.checked.Load(), base)
	}
	if !slices.ContainsFunc(w.app.store.good, func(h held) bool { return h.height == base }) {
		t.Fatalf("the checked base %d is removed: %v", base, w.app.store.good)
	}
	if h := w.retainHeight(); h == 0 || h > base {
		t.Fatalf("retain height %d after a mismatch, base %d", h, base)
	}
	w.app.blocks = logBlocks{w: w}
	checks := log.ok
	w.retainBlocks(14)
	if log.ok != checks || w.app.checked.Load() != base {
		t.Fatalf("after a mismatch the anchor checked again (%d checks) and moved the base to %d", log.ok-checks, w.app.checked.Load())
	}
}

func TestRetentionBytes(t *testing.T) {
	const day = 86400
	const perDay, snap = 1000, 100
	for _, c := range []struct {
		name    string
		budget  int64
		minAge  uint64
		maxAge  uint64
		within  bool
		reaches uint64
		keep    int
	}{
		{"no budget: the window", 0, 365 * day, 730 * day, true, 700 * day, 2},
		{"sixty days fit", 60*perDay + 4*snap, 30 * day, 60 * day, true, 55 * day, 2},
		{"two hundred days fit", 200*perDay + 4*snap, 30 * day, 200 * day, true, 150 * day, 2},
		{"sixty days fit, many fresh snapshots", 60*perDay + 70*snap, 30 * day, 70 * day, true, 55 * day, 64},
		{"forty-five days: over until the next rung", 45*perDay + 4*snap, 30 * day, 60 * day, false, 30 * day, 2},
		{"forty-five days, many fresh snapshots", 45*perDay + 70*snap, 30 * day, 45 * day, true, 40 * day, 64},
		{"less than the floor", 10 * perDay, 30 * day, 60 * day, false, 30 * day, 2},
	} {
		longest := uint64(0)
		var files []held
		cum := int64(0)
		var old, bytes int64
		for d := 1; d <= 800; d++ {
			cum += perDay
			files = append(files, held{height: int64(d), time: uint64(d * day), size: snap, cum: cum})
			files, old, bytes = retention(files, c.keep, 365*day, c.budget, cum)
			if d < 100 || c.budget == 0 && d <= 366 {
				continue
			}
			age := uint64(d*day) - uint64(old*day)
			longest = max(longest, age)
			if old == 0 || age < c.minAge || age > c.maxAge {
				t.Fatalf("%s: day %d: the base is %d days old", c.name, d, age/day)
			}
			if c.budget > 0 && c.within && bytes > c.budget {
				t.Fatalf("%s: day %d: %d bytes kept for a budget of %d", c.name, d, bytes, c.budget)
			}
			base := files[slices.IndexFunc(files, func(h held) bool { return h.height == old })]
			if want := cum - base.cum + int64(len(files))*snap; bytes != want {
				t.Fatalf("%s: day %d: %d bytes reported, %d kept", c.name, d, bytes, want)
			}
		}
		if longest < c.reaches {
			t.Errorf("%s: the base never keeps more than %d days though the budget allows more", c.name, longest/day)
		}
	}
}

type sizedBlocks struct {
	base int64
	size int
}

func (b sizedBlocks) Base() int64 { return b.base }
func (b sizedBlocks) LoadBlockMeta(h int64) *types.BlockMeta {
	if h < b.base {
		return nil
	}
	return &types.BlockMeta{BlockSize: b.size}
}

func TestStoreCountsNothingWithoutBlocks(t *testing.T) {
	s := &Store{}
	s.Count(sizedBlocks{base: 0, size: 10}, 1000)
	if s.cum != 0 || s.counted != 0 {
		t.Fatalf("an empty block store counted %d to %d", s.cum, s.counted)
	}
}

func TestStoreCountsBlockBytes(t *testing.T) {
	for _, c := range []struct {
		name  string
		steps []int64
	}{
		{"at start, all at once", []int64{40}},
		{"block by block", []int64{11, 12, 20, 21, 30, 40}},
	} {
		s := &Store{good: []held{{height: 12, cum: -1}, {height: 30, cum: -1}}}
		for _, to := range c.steps {
			s.Count(sizedBlocks{base: 11, size: 10}, to)
		}
		if s.cum != 300 || s.good[0].cum != 20 || s.good[1].cum != 200 || s.cumAt(40) != 300 || s.cumAt(41) != -1 || s.cumAt(39) != -1 {
			t.Errorf("%s: cum %d, held %+v", c.name, s.cum, s.good)
		}
	}
}

type sizedLog struct{ logBlocks }

func (b sizedLog) LoadBlockMeta(h int64) *types.BlockMeta {
	if h < 1 || h > b.Height() {
		return nil
	}
	return &types.BlockMeta{BlockSize: 1000}
}

func TestRetainCountsBlocksAtCommit(t *testing.T) {
	w, _ := retainNet(t, true, 0)
	w.app.blocks = sizedLog{logBlocks{w: w}}
	w.app.cfg.RetainBytes = 1 << 40
	var reported []int64
	w.app.onBytes = func(_, held, _ int64) { reported = append(reported, held) }
	w.retainBlocks(20)
	if w.app.snaps.last != w.app.height {
		t.Fatalf("the restart needs a snapshot at the head %d, the last is %d", w.app.height, w.app.snaps.last)
	}
	if w.app.store.cum < 1000*int64(len(w.log)-1) || len(reported) == 0 || reported[len(reported)-1] < 1000 {
		t.Fatalf("counted %d bytes for %d blocks, reported %v", w.app.store.cum, len(w.log), reported)
	}
	a, err := New(w.app.verify, w.app.cfg)
	if err != nil {
		t.Fatal(err)
	}
	a.clock, a.blocks = w.app.clock, sizedLog{logBlocks{w: w}}
	if err := a.retainAtStart(); err != nil {
		t.Fatal(err)
	}
	a.rebuilds.Wait()
	if a.store.cum != 1000*int64(len(w.log)) || slices.ContainsFunc(a.store.good, func(h held) bool { return h.cum < 0 }) {
		t.Fatalf("after a restart: counted %d bytes for %d blocks, kept %+v", a.store.cum, len(w.log), a.store.good)
	}
}
