package fresh

import (
	"testing"
)

const (
	unit   = 5
	ttl    = 12 * unit
	half   = ttl / 2
	slack  = 2 * unit
	lag    = unit
	tol    = slack - lag
	maxErr = 60 * unit
)

type world struct {
	t        testing.TB
	n        *Node
	now      uint64
	h        uint64
	bt       uint64
	btSince  uint64
	bootAt   uint64
	boot     BootID
	stallAt  int64
	haltAt   int64
	crawlAt  int64
	faulty   bool
	credit   uint64
	timeBad  bool
	clockErr int64
	badClock bool
	firstOK  bool
	wallAt   int64
	wallBt   uint64
	wallAge  uint64
	wallBad  bool
}

func newWorld(t testing.TB) *world {
	w := &world{t: t, now: unit, h: 1, bt: unit, btSince: unit, stallAt: -1, haltAt: -1, crawlAt: -1, firstOK: true, wallAt: -1}
	w.n = w.node(Saved{})
	return w
}

func (w *world) node(s Saved) *Node {
	n, err := New(Params{TTL: ttl, Slack: slack}, s)
	if err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) clock() uint64 { return w.now - w.bootAt }

func (w *world) wall() uint64 { return uint64(max(int64(w.now)+w.clockErr, 0)) }

func (w *world) tick(nbt uint64, block bool) {
	if !w.n.nonced || w.clock()+unit > w.n.lastNonce+half {
		w.t.Fatalf("tick at %d past a due round", w.now)
	}
	w.now += unit
	if block {
		w.h++
	}
	if nbt != w.bt {
		w.btSince = w.now
	}
	w.bt = nbt
}

func (w *world) honest(l uint64) {
	w.tick(max(w.bt, w.now+unit-l), true)
	w.stallAt, w.haltAt, w.crawlAt = -1, -1, -1
}

func (w *world) honest0() { w.honest(0) }

func (w *world) stall() {
	w.tick(w.bt, true)
	if w.stallAt < 0 {
		w.stallAt = int64(w.now)
	}
	w.haltAt, w.faulty = -1, true
}

func (w *world) crawl() {
	nbt := w.bt
	if (w.now/unit)%3 == 0 {
		nbt += unit
	}
	w.tick(nbt, true)
	if w.crawlAt < 0 {
		w.crawlAt = int64(w.now)
	}
	w.haltAt, w.faulty = -1, true
}

func (w *world) halt() {
	if w.haltAt < 0 {
		w.haltAt = int64(w.now)
	}
	w.tick(w.bt, false)
	w.faulty = true
}

func (w *world) skew(e int64) {
	w.clockErr = e
	w.badClock = w.badClock || e > tol || e < -tol
}

func (w *world) round(deny bool) bool {
	same := w.n.sameClock(w.boot)
	timeBad := !deny && !w.n.timeOK(Head{w.h, w.bt}, w.clock(), w.boot)
	before := w.n.Fresh(w.clock(), w.boot)
	replaced := w.n.saved
	pass := w.n.Round(Head{w.h, w.bt}, !deny, w.clock(), w.boot, w.wall())
	if pass && w.n.saved != replaced {
		if !same {
			w.credit = w.now - w.bt
		} else if w.now-w.bt <= lag {
			w.credit = 0
		}
	}
	if pass && !same && !before && w.n.Fresh(w.clock(), w.boot) && !(w.wallAt >= 0 && w.bt == w.wallBt) {
		w.wallAt, w.wallBt, w.wallAge = int64(w.now), w.bt, w.now-w.btSince
		w.wallBad = w.clockErr > tol || w.clockErr < -tol
	}
	w.timeBad = timeBad
	w.faulty = w.faulty || deny
	return pass
}

func (w *world) restart() {
	w.firstOK = w.firstOK && (!w.n.saved.OK || w.n.saved.Checked)
	w.n = w.node(w.n.Saved())
}

func (w *world) reboot() {
	w.firstOK = !w.n.saved.OK || w.n.saved.Checked
	w.boot[0]++
	w.bootAt = w.now
	w.n = w.node(w.n.Saved())
}

func (w *world) rebootRound() {
	w.reboot()
	w.round(false)
	w.check()
}

func (w *world) fresh() bool { return w.n.Fresh(w.clock(), w.boot) }

func (w *world) check() {
	w.t.Helper()
	fresh := w.fresh()
	if w.stallAt >= 0 && fresh && w.now >= uint64(w.stallAt)+ttl+slack+lag+w.credit {
		w.t.Fatalf("fresh at %d, stalled since %d (credit %d)", w.now, w.stallAt, w.credit)
	}
	if w.crawlAt >= 0 && fresh && w.now >= uint64(w.crawlAt)+ttl+half+w.credit {
		w.t.Fatalf("fresh at %d, crawling since %d", w.now, w.crawlAt)
	}
	if w.haltAt >= 0 && fresh && w.now >= uint64(w.haltAt)+half+ttl+w.credit {
		w.t.Fatalf("fresh at %d, halted since %d", w.now, w.haltAt)
	}
	if fresh && !w.n.saved.Checked && (w.wallAt < 0 || w.n.saved.Boot != w.boot) {
		w.t.Fatal("fresh on an unchecked saved round without a wall grant")
	}
	if w.wallAt >= 0 && !w.wallBad && w.wallAge > slack+tol {
		w.t.Fatalf("granted on block time %d s old by an honest wall clock", w.wallAge)
	}
	if w.wallAt >= 0 && w.bt == w.wallBt && fresh && w.now >= uint64(w.wallAt)+ttl {
		w.t.Fatalf("fresh at %d on block time frozen since the wall grant at %d", w.now, w.wallAt)
	}
	if !w.faulty && w.timeBad {
		w.t.Fatalf("an honest round failed the time check at %d", w.now)
	}
	if !w.faulty && w.n.nonced && !w.n.failed && !w.n.Due(w.clock()) && w.clock() >= 2*half && !fresh {
		w.t.Fatalf("an honest node is stale at %d", w.now)
	}
	if !w.faulty && !w.badClock && w.firstOK && w.n.nonced && !w.n.failed && !fresh {
		w.t.Fatalf("an honest node with an honest clock is stale after a passed round at %d", w.now)
	}
}

func (w *world) steps(k int, step func()) {
	for range k {
		step()
		w.check()
	}
}

func (w *world) cycle(step func()) {
	w.steps(half/unit, step)
	w.round(false)
	w.check()
}

func (w *world) cycles(n int, step func()) {
	for range n {
		w.cycle(step)
	}
}

func start(t testing.TB) *world {
	w := newWorld(t)
	w.round(false)
	w.check()
	w.cycle(w.honest0)
	return w
}

func (w *world) stalled() *world {
	w.cycles(4, w.stall)
	return w
}

func TestScenarios(t *testing.T) {
	for _, c := range []struct {
		name  string
		run   func(w *world)
		fresh bool
	}{
		{"honest", func(w *world) { w.cycles(5, w.honest0) }, true},
		{"lag", func(w *world) {
			w.steps(half/unit-1, w.honest0)
			w.honest(lag)
			w.round(false)
		}, true},
		{"reboot", func(w *world) {
			w.honest(0)
			w.rebootRound()
			if !w.fresh() || w.n.saved.Checked {
				t.Fatal("not fresh on the first round after a reboot")
			}
			w.cycle(w.honest0)
			if !w.n.saved.Checked {
				t.Fatal("not replaced after TTL/2")
			}
		}, true},
		{"reboot with the clock ahead", func(w *world) {
			w.honest(0)
			w.skew(slack + unit)
			w.rebootRound()
			if w.fresh() {
				t.Fatal("fresh with the clock ahead")
			}
			w.cycle(w.honest0)
		}, true},
		{"reboot with the clock behind", func(w *world) {
			w.honest(0)
			w.skew(-maxErr)
			w.rebootRound()
		}, true},
		{"reboot twice", func(w *world) {
			w.honest(0)
			w.rebootRound()
			w.honest(0)
			w.rebootRound()
			if w.fresh() {
				t.Fatal("a second wall grant without a checked round between")
			}
			w.cycle(w.honest0)
		}, true},
		{"restart after the wall grant", func(w *world) {
			w.honest(0)
			w.rebootRound()
			w.honest(0)
			w.restart()
			w.round(false)
			if w.fresh() {
				t.Fatal("a wall grant on the same boot")
			}
			w.cycle(w.honest0)
		}, true},
		{"stall", func(w *world) { w.stalled() }, false},
		{"reboot in a stall", func(w *world) {
			w.stalled().stall()
			w.rebootRound()
			w.cycles(3, w.stall)
		}, false},
		{"reboot in a new stall", func(w *world) {
			w.stall()
			w.rebootRound()
			if !w.fresh() {
				t.Fatal("not fresh on a stall younger than slack")
			}
			w.cycles(3, w.stall)
		}, false},
		{"reboot in a stall with the clock behind", func(w *world) {
			w.stalled().stall()
			w.skew(-maxErr)
			w.rebootRound()
			if !w.fresh() {
				t.Fatal("the clock set back did not fool the wall check")
			}
			w.cycle(w.stall)
			if !w.fresh() {
				t.Fatal("lost freshness before TTL")
			}
			w.cycle(w.stall)
		}, false},
		{"reboot loop in a stall with the clock behind", func(w *world) {
			w.stalled().stall()
			w.skew(-maxErr)
			w.rebootRound()
			w.cycle(w.stall)
			for range 3 {
				w.stall()
				w.rebootRound()
				w.cycle(w.stall)
			}
		}, false},
		{"restart in a stall with the clock behind", func(w *world) {
			w.skew(-maxErr)
			w.steps(half/unit, w.stall)
			w.restart()
			w.round(false)
		}, false},
		{"crawl", func(w *world) { w.cycles(4, w.crawl) }, false},
		{"restart loop", func(w *world) {
			for range 12 {
				w.stall()
				w.restart()
				w.round(false)
				w.check()
			}
		}, false},
		{"restart keeps the check", func(w *world) {
			w.honest(0)
			w.rebootRound()
			w.cycles(2, w.honest0)
			w.honest(0)
			w.restart()
			w.round(false)
		}, true},
		{"halt", func(w *world) { w.cycles(3, w.halt) }, false},
		{"reboot in a halt with the clock behind", func(w *world) {
			w.steps(2, w.honest0)
			w.steps(half/unit-2, w.halt)
			w.round(false)
			w.cycles(2, w.halt)
			w.skew(-maxErr)
			w.rebootRound()
			if !w.fresh() {
				t.Fatal("the clock set back did not fool the wall check")
			}
			w.cycles(2, w.halt)
		}, false},
		{"reboot in a halt with the clock behind, no new block", func(w *world) {
			w.cycles(3, w.halt)
			w.skew(-maxErr)
			w.rebootRound()
		}, false},
		{"first start on a stalled chain with the clock behind", func(w *world) {
			w.stalled()
			w.n = w.node(Saved{})
			w.firstOK = true
			w.skew(-maxErr)
			w.round(false)
			w.check()
			if !w.fresh() {
				t.Fatal("the clock set back did not fool the wall check")
			}
			w.cycle(w.stall)
			w.cycle(w.stall)
		}, false},
		{"first start on a halted chain with the clock behind", func(w *world) {
			w.cycles(3, w.halt)
			w.n = w.node(Saved{})
			w.skew(-maxErr)
			w.round(false)
			w.check()
			w.cycle(w.halt)
			w.cycle(w.halt)
		}, false},
		{"denied", func(w *world) {
			for range 4 {
				w.steps(half/unit, w.honest0)
				w.round(true)
			}
		}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := start(t)
			c.run(w)
			w.check()
			if w.fresh() != c.fresh {
				t.Fatalf("fresh = %v", w.fresh())
			}
		})
	}
}

func TestFirstStart(t *testing.T) {
	w := newWorld(t)
	w.round(false)
	w.check()
	if !w.fresh() {
		t.Fatal("not fresh on the first round")
	}
	w = newWorld(t)
	w.skew(slack + unit)
	w.round(false)
	w.check()
	if w.fresh() || !w.n.saved.OK {
		t.Fatal("fresh with the clock ahead, or nothing saved")
	}
	w.cycle(w.honest0)
	if !w.fresh() {
		t.Fatal("not fresh after TTL/2 with the clock ahead")
	}
}

func TestWallCheck(t *testing.T) {
	saved := Saved{OK: true, Head: Head{Height: 5, Time: 1000}, Clock: 7, Boot: BootID{1}, Checked: true}
	for _, c := range []struct {
		name  string
		saved Saved
		head  Head
		wall  uint64
		fresh bool
	}{
		{"on time", saved, Head{6, 1100}, 1100, true},
		{"within slack", saved, Head{6, 1100}, 1100 + slack, true},
		{"past slack", saved, Head{6, 1100}, 1100 + slack + 1, false},
		{"behind the saved round", saved, Head{6, 999}, 999, false},
		{"after an unchecked round", Saved{OK: true, Head: Head{5, 1000}, Boot: BootID{1}}, Head{6, 1100}, 1100, false},
		{"nothing saved", Saved{}, Head{1, 1100}, 1100, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, err := New(Params{TTL: ttl, Slack: slack}, c.saved)
			if err != nil {
				t.Fatal(err)
			}
			if !n.Round(c.head, true, 3, BootID{2}, c.wall) || n.Fresh(3, BootID{2}) != c.fresh {
				t.Fatalf("fresh = %v", n.Fresh(3, BootID{2}))
			}
		})
	}
}

func TestParams(t *testing.T) {
	for _, p := range []Params{{TTL: 60, Slack: 30}, {TTL: 1, Slack: 0}, {TTL: 60, Slack: 40}} {
		if p.Validate() == nil {
			t.Fatalf("%+v accepted", p)
		}
	}
	if (Params{TTL: 300, Slack: 30}).Validate() != nil {
		t.Fatal("the draft parameters are refused")
	}
}

func TestSavedRoundTrip(t *testing.T) {
	s := Saved{OK: true, Head: Head{Height: 9, Time: 1800000000}, Clock: 77, Boot: BootID{1, 2}, Checked: true}
	b := s.Append(nil)
	got, err := DecodeSaved(b)
	if err != nil || got != s {
		t.Fatalf("%+v %v", got, err)
	}
	for i := range b {
		bad := append([]byte(nil), b...)
		bad[i] ^= 0x80
		if g, err := DecodeSaved(bad); err == nil && g == s {
			t.Fatalf("byte %d flipped and decoded to the same round", i)
		}
	}
	if _, err := DecodeSaved(b[:len(b)-1]); err == nil {
		t.Fatal("a truncated round decoded")
	}
}

func FuzzRounds(f *testing.F) {
	f.Add([]byte{0, 0, 0, 6, 0, 0, 0, 6, 1, 1, 1, 6, 4, 6, 5, 6})
	f.Fuzz(func(t *testing.T, steps []byte) {
		w := newWorld(t)
		w.round(false)
		for _, s := range steps {
			if !w.n.Due(w.clock()) && w.clock()+unit <= w.n.lastNonce+half {
				switch s % 9 {
				case 0:
					w.honest(0)
				case 1:
					w.honest(lag)
				case 2:
					w.stall()
				case 3:
					w.halt()
				case 4:
					w.crawl()
				case 5:
					w.restart()
					w.round(false)
				case 6:
					w.reboot()
					w.round(false)
				case 7:
					w.skew(int64(s>>4)*unit - 8*unit)
				default:
					w.round(s&16 != 0)
				}
			} else {
				w.round(s%5 == 0)
			}
			w.check()
		}
	})
}
