package fresh

import (
	"testing"
)

const (
	unit  = 10
	ttl   = 6 * unit
	half  = ttl / 2
	slack = unit
	lag   = unit
)

type world struct {
	t       testing.TB
	n       *Node
	now     uint64
	h       uint64
	bt      uint64
	bootAt  uint64
	boot    BootID
	stallAt int64
	haltAt  int64
	crawlAt int64
	faulty  bool
	credit  uint64
	timeBad bool
}

func newWorld(t testing.TB) *world {
	w := &world{t: t, now: unit, h: 1, bt: unit, stallAt: -1, haltAt: -1, crawlAt: -1}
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

func (w *world) tick(nbt uint64, block bool) {
	if !w.n.nonced || w.clock()+unit > w.n.lastNonce+half {
		w.t.Fatalf("tick at %d past a due round", w.now)
	}
	w.now += unit
	if block {
		w.h++
	}
	w.bt = nbt
}

func (w *world) honest(l uint64) {
	w.tick(max(w.bt, w.now+unit-l), true)
	w.stallAt, w.haltAt, w.crawlAt = -1, -1, -1
}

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

func (w *world) round(deny bool) bool {
	same := w.n.sameClock(w.boot)
	timeBad := !deny && !w.n.timeOK(Head{w.h, w.bt}, w.clock(), w.boot)
	replaced := w.n.saved
	pass := w.n.Round(Head{w.h, w.bt}, !deny, w.clock(), w.boot)
	if pass && w.n.saved != replaced {
		if !same {
			w.credit = w.now - w.bt
		} else if w.now-w.bt <= lag {
			w.credit = 0
		}
	}
	w.timeBad = timeBad
	w.faulty = w.faulty || deny
	return pass
}

func (w *world) restart() { w.n = w.node(w.n.Saved()) }

func (w *world) reboot() {
	w.boot[0]++
	w.bootAt = w.now
	w.n = w.node(w.n.Saved())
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
	if fresh && !w.n.saved.Checked {
		w.t.Fatal("fresh on an unchecked saved round")
	}
	if !w.faulty && w.timeBad {
		w.t.Fatalf("an honest round failed the time check at %d", w.now)
	}
	if !w.faulty && w.n.nonced && !w.n.failed && !w.n.Due(w.clock()) && w.clock() >= 2*half && !fresh {
		w.t.Fatalf("an honest node is stale at %d", w.now)
	}
}

func (w *world) cycle(step func()) {
	for range 3 {
		step()
		w.check()
	}
	w.round(false)
	w.check()
}

func start(t testing.TB) *world {
	w := newWorld(t)
	w.round(false)
	w.cycle(func() { w.honest(0) })
	return w
}

func TestScenarios(t *testing.T) {
	honest := func(w *world) func() { return func() { w.honest(0) } }
	for _, c := range []struct {
		name  string
		run   func(w *world)
		fresh bool
	}{
		{"honest", func(w *world) {
			for range 5 {
				w.cycle(honest(w))
			}
		}, true},
		{"lag", func(w *world) {
			w.honest(0)
			w.honest(0)
			w.honest(lag)
			w.round(false)
		}, true},
		{"stall", func(w *world) {
			for range 4 {
				w.cycle(w.stall)
			}
		}, false},
		{"crawl", func(w *world) {
			for range 4 {
				w.cycle(w.crawl)
			}
		}, false},
		{"reboot in a stall", func(w *world) {
			for range 4 {
				w.cycle(w.stall)
			}
			w.reboot()
			w.round(false)
			for range 3 {
				w.cycle(w.stall)
			}
		}, false},
		{"restart loop", func(w *world) {
			for range 12 {
				w.stall()
				w.restart()
				w.round(false)
				w.check()
			}
		}, false},
		{"restart keeps the check", func(w *world) {
			w.reboot()
			w.round(false)
			w.cycle(honest(w))
			w.cycle(honest(w))
			w.honest(0)
			w.restart()
			w.round(false)
		}, true},
		{"halt", func(w *world) {
			for range 3 {
				w.cycle(w.halt)
			}
		}, false},
		{"denied", func(w *world) {
			for range 4 {
				for range 3 {
					w.honest(0)
				}
				w.round(true)
			}
		}, false},
		{"first round only saves", func(w *world) {
			w.n = w.node(Saved{})
			w.round(false)
		}, false},
		{"reboot recovers", func(w *world) {
			w.reboot()
			w.round(false)
			w.cycle(honest(w))
			if w.fresh() {
				t.Fatal("fresh right after the round that saves")
			}
			w.cycle(honest(w))
		}, true},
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
				switch s % 8 {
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
				default:
					w.round(s&8 != 0)
				}
			} else {
				w.round(s%5 == 0)
			}
			w.check()
		}
	})
}
