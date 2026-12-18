//go:build stand && linux

package chain

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"
	"golang.org/x/sys/unix"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fresh"
)

const (
	replacePulse  = anchortest.ReplacePulse
	replaceAfter  = 45 * time.Second
	replacePoll   = 250 * time.Millisecond
	clientTTL     = 8 * time.Second
	clientLag     = 2*replacePulse + 2*time.Second
	clientTimeout = 2 * time.Second
	clientRetry   = 2 * clientTimeout
	clockMatch    = 1500 * time.Millisecond
	clockError    = 5 * time.Second
)

type membership struct {
	at  time.Duration
	set []int
}

type replaceStand struct {
	*anchortest.NetStand
	mu          sync.Mutex
	members     []membership
	obs         []observation
	began       time.Time
	source      int
	sets        map[uint64][]int
	stopMonitor func()
}

type observation struct {
	round     int
	at        time.Duration
	who       int
	code      int
	clockBad  bool
	undecoded bool
	pulse     fresh.Pulse
	clock     uint64
	cur       fresh.Pulse
	hasCur    bool
}

func kernelSynced() bool {
	var t unix.Timex
	st, err := unix.Adjtimex(&t)
	return err == nil && st != unix.TIME_ERROR && t.Status&unix.STA_UNSYNC == 0 && time.Duration(t.Maxerror)*time.Microsecond <= clockError
}

func (s *replaceStand) observe(i int) observation {
	before := kernelSynced()
	o := observation{at: time.Since(s.began), who: i}
	code, a, _ := s.Ask(i, false)
	o.code, o.undecoded = code, code == http.StatusOK && a == nil
	if a != nil {
		o.pulse, o.clock = a.Pulse, a.Clock
	}
	o.clockBad = !before || !kernelSynced()
	if _, c, err := s.Ask(i, true); err == nil && c != nil {
		o.cur, o.hasCur = c.Pulse, true
	}
	return o
}

func (s *replaceStand) monitor() (add func(...int), drop func(...int)) {
	var mu sync.Mutex
	var watching []int
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for round := 0; ctx.Err() == nil; round++ {
			mu.Lock()
			now := slices.Clone(watching)
			mu.Unlock()
			for _, i := range now {
				o := s.observe(i)
				o.round = round
				s.mu.Lock()
				s.obs = append(s.obs, o)
				s.mu.Unlock()
			}
			select {
			case <-ctx.Done():
			case <-time.After(replacePoll):
			}
		}
	}()
	var once sync.Once
	s.stopMonitor = func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	s.T.Cleanup(s.stopMonitor)
	return func(is ...int) {
			mu.Lock()
			watching = append(watching, is...)
			mu.Unlock()
		}, func(is ...int) {
			mu.Lock()
			watching = slices.DeleteFunc(watching, func(i int) bool { return slices.Contains(is, i) })
			mu.Unlock()
		}
}

func (s *replaceStand) setMembers(set []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.members = append(s.members, membership{at: time.Since(s.began), set: slices.Clone(set)})
}

func (s *replaceStand) member(i int, at time.Duration) bool {
	var set []int
	for _, m := range s.members {
		if m.at <= at {
			set = m.set
		}
	}
	return slices.Contains(set, i)
}

func (s *replaceStand) setAt(h uint64) []int {
	if set, ok := s.sets[h]; ok {
		return set
	}
	set := s.ValidatorsAt(s.source, h+1)
	s.sets[h] = set
	return set
}

func (s *replaceStand) counted(p *fresh.Pulse) (uint64, bool) {
	if p.Height == 0 {
		return 0, false
	}
	return fresh.PulseTime([]byte(anchortest.NetChain), p, s.Signers(s.setAt(p.Height)))
}

func (s *replaceStand) heights(from, to uint64) {
	for h := from; h <= to; h++ {
		set := s.setAt(h)
		first := time.Duration(-1)
		most := map[int][]int{}
		for _, o := range s.obs {
			if _, ok := s.counted(&o.pulse); ok && o.code == http.StatusOK && o.pulse.Height == h && first < 0 {
				first = o.at
			}
			if o.hasCur && o.cur.Height == h {
				sg := s.SigsOf(&o.cur)
				if prev, ok := most[o.who]; !ok || countIn(sg, set) > countIn(prev, set) {
					most[o.who] = sg
				}
			}
		}
		var line []string
		for i := range s.Anchors {
			if sg, ok := most[i]; ok {
				line = append(line, fmt.Sprintf("%s:[%s]", s.Names[i], s.Label(sg)))
			}
		}
		s.T.Logf("pulse height %d, counted by set [%s]: first served complete at %v; most signatures of a current pulse per anchor %s", h, s.Label(set), first.Round(time.Millisecond), strings.Join(line, " "))
	}
}

func (s *replaceStand) served(h uint64) bool {
	return slices.ContainsFunc(s.obs, func(o observation) bool {
		_, ok := s.counted(&o.pulse)
		return ok && o.code == http.StatusOK && o.pulse.Height == h
	})
}

func countIn(sg, set []int) int {
	n := 0
	for _, x := range sg {
		if slices.Contains(set, x) {
			n++
		}
	}
	return n
}

type oldPulse struct {
	o   observation
	age int64
}

func (s *replaceStand) verify(t *testing.T, changes []uint64) {
	t.Helper()
	events := s.clockEvents()
	logged := func(at time.Duration) bool {
		return slices.ContainsFunc(events, func(e time.Duration) bool { return e > at-clockMatch && e < at+clockMatch })
	}
	miscounted, artifacts, bad := 0, 0, 0
	worst := map[int]int64{}
	var olds []oldPulse
	rounds := map[int][]observation{}
	last := 0
	for _, o := range s.obs {
		rounds[o.round] = append(rounds[o.round], o)
		last = max(last, o.round)
		if o.code == http.StatusOK && o.undecoded {
			if bad++; bad <= 5 {
				t.Errorf("%s answered /fresh 200 at %v with a body that does not decode", s.Names[o.who], o.at.Round(time.Millisecond))
			}
			continue
		}
		if o.code == http.StatusOK {
			pt, ok := s.counted(&o.pulse)
			if !ok {
				if miscounted++; miscounted <= 5 {
					t.Errorf("%s served at %v a pulse at height %d signed by [%s] that the set [%s] of that height does not count", s.Names[o.who], o.at.Round(time.Millisecond), o.pulse.Height, s.Label(s.SigsOf(&o.pulse)), s.Label(s.setAt(o.pulse.Height)))
				}
				continue
			}
			age := int64(o.clock) - int64(pt)
			worst[o.who] = max(worst[o.who], age)
			if age > int64(2*replacePulse/time.Second) {
				olds = append(olds, oldPulse{o, age})
			}
			continue
		}
		if !s.member(o.who, o.at) {
			continue
		}
		if o.clockBad && logged(o.at) {
			artifacts++
			continue
		}
		if bad++; bad <= 5 {
			t.Errorf("%s, a member of the set, answered /fresh %d at %v (the stand's clock flag down: %v, an anchor logged it: %v)", s.Names[o.who], o.code, o.at.Round(time.Millisecond), o.clockBad, logged(o.at))
		}
	}
	if miscounted > 5 || bad > 5 {
		t.Errorf("%d answers not counted by the set of their height, %d failed answers of members in all", miscounted, bad)
	}
	for _, r := range changes {
		for h := r; h <= r+2; h++ {
			if !s.served(h) {
				t.Errorf("no anchor served a pulse at height %d (block %d changed the set) that the set of that height counts", h, r)
			}
		}
	}
	lag := int64(clientLag / time.Second)
	skipped, worstBest := 0, int64(-1)
	var flagged []string
	gapFrom, gap, gapAt := time.Duration(-1), time.Duration(0), time.Duration(0)
	var end time.Duration
	for r := range last + 1 {
		obs := rounds[r]
		if len(obs) == 0 {
			continue
		}
		at := obs[0].at
		end = at
		if slices.ContainsFunc(obs, func(o observation) bool { return o.clockBad }) {
			skipped++
			flagged = append(flagged, at.Round(100*time.Millisecond).String())
			if !logged(at) {
				t.Errorf("monitor round %d at %v saw the stand's clock flag down, but no anchor logged its clock as not synchronized within %v", r, at.Round(time.Millisecond), clockMatch)
			}
			continue
		}
		best := int64(-1)
		for _, o := range obs {
			if o.code != http.StatusOK || !s.member(o.who, o.at) {
				continue
			}
			if pt, ok := s.counted(&o.pulse); ok {
				if age := int64(o.clock) - int64(pt); best < 0 || age < best {
					best = age
				}
			}
		}
		if best < 0 {
			worstBest = 1 << 40
		} else {
			worstBest = max(worstBest, best)
		}
		switch {
		case best >= 0 && best <= lag && gapFrom >= 0:
			if d := at - gapFrom; d > gap {
				gap, gapAt = d, gapFrom
			}
			gapFrom = -1
		case (best < 0 || best > lag) && gapFrom < 0:
			gapFrom = at
		}
	}
	if gapFrom >= 0 && end-gapFrom > gap {
		gap, gapAt = end-gapFrom, gapFrom
	}
	if gap >= clientRetry {
		t.Errorf("from %v for %v no member of the set served a counted pulse at most %d s old: a client round and its retry %v later would both fail", gapAt.Round(time.Millisecond), gap.Round(time.Millisecond), lag, clientRetry)
	}
	slices.SortFunc(olds, func(a, b oldPulse) int { return int(b.age - a.age) })
	for _, x := range olds[:min(len(olds), 5)] {
		var ages []string
		for _, sg := range x.o.pulse.Sigs {
			if w := s.Who(sg.Anchor); w >= 0 {
				ages = append(ages, fmt.Sprintf("%s %d s", s.Names[w], int64(x.o.clock)-int64(sg.Time)))
			}
		}
		t.Logf("old pulse: %s at %v served height %d, %d s old; its signatures by age: %s", s.Names[x.o.who], x.o.at.Round(time.Millisecond), x.o.pulse.Height, x.age, strings.Join(ages, ", "))
	}
	var ev []string
	for _, e := range events {
		ev = append(ev, e.Round(100*time.Millisecond).String())
	}
	t.Logf("%d observations in %d monitor rounds; %d rounds skipped for the stand's clock flag (at %s; anchors logged it at %s), %d failed answers of members put down to it; the oldest best pulse of a round %d s, the longest stretch without a counted pulse at most %d s old %v; %d answers older than %v; the oldest counted pulse per anchor (s): %s",
		len(s.obs), last+1, skipped, strings.Join(flagged, " "), strings.Join(ev, " "), artifacts, worstBest, lag, gap.Round(time.Millisecond), len(olds), 2*replacePulse, s.ages(worst))
}

func (s *replaceStand) clockEvents() []time.Duration {
	var out []time.Duration
	for _, a := range s.Anchors {
		b, _ := os.ReadFile(filepath.Join(a.Home, "anchor.log"))
		for _, l := range strings.Split(string(b), "\n") {
			if !strings.Contains(l, "the clock is not synchronized") {
				continue
			}
			open, end := strings.IndexByte(l, '['), strings.IndexByte(l, ']')
			if open < 0 || end < open {
				continue
			}
			at, err := time.ParseInLocation("2006-01-02|15:04:05.000", l[open+1:end], time.Local)
			if err == nil {
				out = append(out, at.Sub(s.began))
			}
		}
	}
	slices.Sort(out)
	return out
}

func (s *replaceStand) ages(m map[int]int64) string {
	var out []string
	for i := range s.Anchors {
		if a, ok := m[i]; ok {
			out = append(out, fmt.Sprintf("%s %d", s.Names[i], a))
		}
	}
	return strings.Join(out, ", ")
}

func (s *replaceStand) client(dir string, first int) (*watched, func()) {
	a := s.Anchors[first]
	light := config.Default().Light
	light.TrustHeight, light.TrustHash, light.Snapshot = 1, s.BlockHash(a, 1), false
	ctx, cancel := context.WithCancel(context.Background())
	w, done := watch(s.T, ctx, Params{Genesis: s.GFile, Dir: dir, Anchors: []config.Anchor{{URL: a.URL(), Reflect: a.At(a.SV), Relay: a.At(anchortest.RelayPort)}},
		RelayPort: anchortest.RelayPort, Light: light, Freshness: config.Freshness{TTL: config.Duration(clientTTL), Slack: config.Duration(12 * time.Second),
			Timeout: config.Duration(clientTimeout), Lag: config.Duration(clientLag), Window: config.Duration(time.Minute), PPM: 100, LogEvery: config.Duration(time.Minute)}})
	var once sync.Once
	stop := func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
	s.T.Cleanup(stop)
	return w, stop
}

func waitFreshClient(t *testing.T, w *watched, what string, within time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	for !w.fresh.Load() {
		if time.Since(start) > within {
			t.Fatalf("%s: not fresh within %v", what, within)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return time.Since(start)
}

func runReplacement(t *testing.T, n int, genesisSet []int, steps []anchortest.ReplaceStep) {
	if testing.Short() {
		t.Skip("runs CometBFT anchors")
	}
	s := &replaceStand{NetStand: anchortest.NewNetStand(t, n, 0), sets: map[uint64][]int{}}
	first := genesisSet[0]
	s.source = first
	s.BeginAddressed(genesisSet)
	if slices.ContainsFunc(steps, func(st anchortest.ReplaceStep) bool { return st.CLI }) {
		s.InitCLI()
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(s.Anchors[first].Home)
		s.Must("chain", "init", "-genesis", cfg.GenesisFile(), "-rpc", s.Anchors[first].URL())
	}
	live, stopLive := s.client(t.TempDir(), first)
	sleepDir := t.TempDir()
	sleeper, stopSleeper := s.client(sleepDir, first)
	waitFreshClient(t, live, "the live client before the change", 60*time.Second)
	waitFreshClient(t, sleeper, "the sleeping client before the change", 60*time.Second)
	stopSleeper()
	s.began = time.Now()
	s.setMembers(genesisSet)
	watchOn, watchOff := s.monitor()
	watchOn(genesisSet...)
	time.Sleep(2 * replacePulse)
	current := slices.Clone(genesisSet)
	var changes []uint64
	for k, st := range steps {
		specs := map[int]string{}
		for _, i := range st.Add {
			specs[i] = s.InitJoin(s.Anchors[i], s.Anchors[current[0]])
			s.ServeQuiet(s.Anchors[i])
		}
		c := s.Replace(st, current, specs, watchOn, s.began)
		s.setMembers(c.Next)
		changes = append(changes, c.Block)
		t.Logf("step %d: removed [%s], added [%s] in block %d (sent at %v, committed by %v); the set from height %d is [%s]", k+1, s.Label(st.Remove), s.Label(st.Add), c.Block, c.Sent.Round(time.Millisecond), time.Since(s.began).Round(time.Millisecond), c.Block+1, s.Label(c.Next))
		s.Settle(st, c)
		watchOff(st.Remove...)
		current = c.Next
		time.Sleep(3 * replacePulse)
	}
	time.Sleep(replaceAfter)
	sleeper, stopSleeper = s.client(sleepDir, first)
	woke := waitFreshClient(t, sleeper, "the sleeping client after the change", 2*clientTTL)
	stopSleeper()
	time.Sleep(replacePulse)
	s.stopMonitor()
	stopLive()
	last := changes[len(changes)-1]
	for _, i := range current {
		deadline := time.Now().Add(30 * time.Second)
		for {
			code, a, err := s.Ask(i, false)
			if a != nil {
				if _, ok := s.counted(&a.Pulse); ok && a.Pulse.Height >= last+2 {
					break
				}
			}
			if time.Now().After(deadline) {
				h := uint64(0)
				if a != nil {
					h = a.Pulse.Height
				}
				t.Errorf("%s after the change: /fresh %d %v, a pulse at %d, not one the set counts at or above %d", s.Names[i], code, err, h, last+2)
				break
			}
			time.Sleep(300 * time.Millisecond)
		}
	}
	top := uint64(s.Height(s.Anchors[current[0]]))
	s.heights(max(changes[0], 2)-1, top)
	s.verify(t, changes)
	t.Logf("changes in blocks %v, head %d; the live client went stale %d times (fresh at the end %v); the sleeping client fresh %v after it woke",
		changes, top, live.stale.Load(), live.fresh.Load(), woke.Round(time.Millisecond))
	if live.stale.Load() != 0 || !live.fresh.Load() {
		t.Errorf("the live client went stale %d times, fresh at the end %v", live.stale.Load(), live.fresh.Load())
	}
}

func TestPulseThroughAReplacementOfOneOfTwo(t *testing.T) {
	runReplacement(t, 3, []int{0, 1}, []anchortest.ReplaceStep{{Remove: []int{1}, Add: []int{2}}})
}

func TestPulseThroughAReplacementOfTwoOfThree(t *testing.T) {
	runReplacement(t, 5, []int{0, 1, 2}, []anchortest.ReplaceStep{{Remove: []int{1, 2}, Add: []int{3, 4}}})
}

func TestPulseThroughAReplacementOfTwoOfThreeOneByOne(t *testing.T) {
	runReplacement(t, 5, []int{0, 1, 2}, []anchortest.ReplaceStep{{Remove: []int{1}, Add: []int{3}}, {Remove: []int{2}, Add: []int{4}}})
}

func TestPulseThroughAReplacementByTheCLI(t *testing.T) {
	runReplacement(t, 3, []int{0, 1}, []anchortest.ReplaceStep{{Add: []int{2}, CLI: true}, {Remove: []int{1}, CLI: true}})
}
