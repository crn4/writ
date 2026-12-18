//go:build stand && linux

package mobile

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/internal/proctest"
	"github.com/crn4/writ/ledger"
)

const (
	phonePulse    = anchortest.ReplacePulse
	phoneTTL      = 8 * time.Second
	phoneClimb    = 60 * time.Second
	phoneHold     = 3 * phonePulse
	phoneSubnet   = 1
	frozenEnv     = "WRIT_PHONE_FROZEN"
	wokeLine      = "woke"
	phoneSettings = `{"snapshot": false, "freshness": {"ttl": "8s", "slack": "16s", "timeout": "2s", "lag": "12s", "window": "20s"}, "loop": {"tick": "300ms", "sweep": "10s", "step": "2s"},
"header_check_timeout": "10s", "memory_limit": 0, "procs": 0, "server_check": "500ms", "server_switch": "8s"}`
)

func init() {
	dir := os.Getenv(frozenEnv)
	if dir == "" {
		return
	}
	b, k := must(os.ReadFile(filepath.Join(dir, "bundle"))), must(os.ReadFile(filepath.Join(dir, "keys")))
	addr := netip.MustParseAddr(must(Inspect(b, k)).Address)
	c, err := Start(filepath.Join(dir, "data"), b, k, netTUN(&addr, nil))
	if err != nil {
		fmt.Println("error", err)
		os.Exit(2)
	}
	sig := make(chan os.Signal, 4)
	signal.Notify(sig, syscall.SIGUSR1)
	tick := time.NewTicker(200 * time.Millisecond)
	for {
		select {
		case <-sig:
			c.Wake()
			fmt.Println(wokeLine)
		case <-tick.C:
			fmt.Println(liveStatus(c))
		}
	}
}

type standPhone struct {
	t       *testing.T
	name    string
	dir     string
	data    string
	keys    []byte
	bundle  []byte
	core    *Core
	proc    *exec.Cmd
	last    atomic.Pointer[Status]
	lines   atomic.Int64
	woke    atomic.Bool
	gone    chan struct{}
	fresh   atomic.Bool
	stale   atomic.Int64
	stopped time.Time
	cancel  context.CancelFunc
	done    chan struct{}
	stopper sync.Once
}

func newStandPhone(t *testing.T, name string, b []byte) *standPhone {
	dir := t.TempDir()
	p := &standPhone{t: t, name: name, dir: dir, data: dir, keys: newKeys(t), bundle: b}
	p.settings()
	return p
}

func newFrozenPhone(t *testing.T, name string, b []byte) *standPhone {
	dir := t.TempDir()
	p := &standPhone{t: t, name: name, dir: dir, data: filepath.Join(dir, "data"), keys: newKeys(t), bundle: b}
	if err := os.MkdirAll(p.data, 0o700); err != nil {
		t.Fatal(err)
	}
	for f, raw := range map[string][]byte{"bundle": b, "keys": p.keys} {
		if err := os.WriteFile(filepath.Join(dir, f), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p.settings()
	return p
}

func (p *standPhone) settings() {
	if err := os.WriteFile(filepath.Join(p.data, SettingsFile), []byte(phoneSettings), 0o600); err != nil {
		p.t.Fatal(err)
	}
}

func (p *standPhone) status() Status {
	if p.core != nil {
		return p.core.Status()
	}
	if st := p.last.Load(); st != nil {
		return *st
	}
	return Status{}
}

func (p *standPhone) poll() {
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan struct{})
	p.fresh.Store(false)
	go func() {
		defer close(p.done)
		for ctx.Err() == nil {
			f := p.status().Fresh
			if !f && p.fresh.Load() {
				p.stale.Add(1)
			}
			p.fresh.Store(f)
			select {
			case <-ctx.Done():
			case <-time.After(300 * time.Millisecond):
			}
		}
	}()
}

func (p *standPhone) start(clk Clock) {
	p.t.Helper()
	addr := address(p.t, p.bundle, p.keys)
	c, err := start(p.dir, p.bundle, p.keys, netTUN(&addr, nil), conn.NewStdNetBind(), clk)
	if err != nil {
		p.t.Fatalf("%s: %v", p.name, err)
	}
	p.core, p.stopper = c, sync.Once{}
	p.poll()
	p.t.Cleanup(p.stop)
}

func (p *standPhone) launch() {
	p.t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), frozenEnv+"="+p.dir, "GOMAXPROCS=2")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	proctest.Child(cmd)
	out, err := cmd.StdoutPipe()
	if err != nil {
		p.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		p.t.Fatal(err)
	}
	p.proc = cmd
	read := make(chan struct{})
	p.gone = read
	go func() {
		defer close(read)
		defer p.last.Store(nil)
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 1<<16), 1<<22)
		for sc.Scan() {
			var st Status
			switch {
			case sc.Text() == wokeLine:
				p.woke.Store(true)
			case json.Unmarshal(sc.Bytes(), &st) == nil:
				p.last.Store(&st)
				p.lines.Add(1)
			default:
				fmt.Fprintf(os.Stderr, "%s: %s\n", p.name, sc.Text())
			}
		}
	}()
	p.poll()
	p.t.Cleanup(func() {
		p.cancel()
		<-p.done
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		cmd.Wait()
		<-read
	})
}

func (p *standPhone) signal(s syscall.Signal) {
	p.t.Helper()
	if err := p.proc.Process.Signal(s); err != nil {
		p.t.Fatalf("%s: %v", p.name, err)
	}
}

func (p *standPhone) stop() {
	p.stopper.Do(func() {
		p.cancel()
		<-p.done
		p.core.Stop()
		p.stopped = time.Now()
	})
}

func (p *standPhone) dump() {
	p.t.Helper()
	st := p.status()
	logs := st.Log
	st.Log = nil
	raw, _ := json.Marshal(st)
	p.t.Logf("%s status: %s", p.name, raw)
	if p.core == nil {
		b, _ := os.ReadFile(filepath.Join(p.data, LogFile))
		logs = []string{string(b)}
	}
	p.t.Logf("%s log:\n%s", p.name, strings.Join(logs, "\n"))
}

func (p *standPhone) await(what string, within time.Duration, ok func(Status) bool) time.Duration {
	p.t.Helper()
	start := time.Now()
	for !ok(p.status()) {
		if time.Since(start) > within {
			p.dump()
			p.t.Fatalf("%s %s: not within %v", p.name, what, within)
		}
		time.Sleep(100 * time.Millisecond)
	}
	return time.Since(start)
}

func isFresh(st Status) bool { return st.Fresh }

func climbed(s *anchortest.NetStand, last uint64, current []int) func(Status) bool {
	return func(st Status) bool {
		if !st.Fresh || st.Height < last+2 {
			return false
		}
		for _, i := range current {
			at := slices.IndexFunc(st.Anchors, func(a statusd.Anchor) bool { return a.URL == s.Anchors[i].URL() })
			if at < 0 || st.Anchors[at].LastOK == 0 {
				return false
			}
		}
		return true
	}
}

func (p *standPhone) wake(s *anchortest.NetStand, last uint64, current []int) (int64, time.Duration, time.Duration) {
	p.t.Helper()
	fresh := p.await("fresh after it woke", 2*phoneTTL, isFresh)
	stale := p.stale.Load()
	climb := fresh + p.await("above the change after it woke", phoneClimb, climbed(s, last, current))
	return stale, fresh, climb
}

func phoneBundle(t *testing.T, s *anchortest.NetStand, g *genesis.Genesis, set []int, height int64) []byte {
	t.Helper()
	var urls []string
	var keys []genesis.Key
	for _, i := range set {
		urls = append(urls, s.Anchors[i].URL())
		keys = append(keys, s.Anchors[i].Anchor.Freshness)
	}
	raw, err := hex.DecodeString(s.BlockHash(s.Anchors[set[0]], height))
	if err != nil || len(raw) != 32 {
		t.Fatalf("block hash at %d: %x %v", height, raw, err)
	}
	srv := seeded(t, "stand server")
	return makeBundle(t, g, strings.Join(urls, ","), keys, uint64(height), [32]byte(raw), pubOf(&srv),
		netip.AddrPortFrom(netip.MustParseAddr(s.Prefix+"254"), 51820), "server.t1.writ.internal")
}

func runPhoneReplacement(t *testing.T, n int, genesisSet []int, steps []anchortest.ReplaceStep) {
	if testing.Short() {
		t.Skip("runs CometBFT anchors")
	}
	if os.Getenv("WRIT_ANCHOR_BIN") == "" {
		t.Setenv("WRIT_ANCHOR_BIN", anchorBin)
	}
	s := anchortest.NewNetStand(t, n, phoneSubnet)
	g := s.BeginAddressed(genesisSet)
	first := genesisSet[0]
	s.WaitHeight(s.Anchors[first], 2, 60*time.Second)
	b := phoneBundle(t, s, &g, genesisSet, 2)
	live, asleep, rebooted := newStandPhone(t, "the open phone", b), newStandPhone(t, "the stopped phone", b), newStandPhone(t, "the stopped phone with another boot", b)
	frozen := newFrozenPhone(t, "the frozen phone", b)
	for _, p := range []*standPhone{live, asleep, rebooted} {
		p.start(&sleepClock{})
	}
	frozen.launch()
	all := []*standPhone{live, asleep, rebooted, frozen}
	for _, p := range all {
		p.await("fresh before the change", 60*time.Second, isFresh)
	}
	asleep.stop()
	rebooted.stop()
	frozen.cancel()
	<-frozen.done
	frozen.signal(syscall.SIGSTOP)
	time.Sleep(time.Second)
	frozenLines := frozen.lines.Load()
	began := time.Now()
	current := slices.Clone(genesisSet)
	var changes []uint64
	for k, st := range steps {
		specs := map[int]string{}
		for _, i := range st.Add {
			specs[i] = s.InitJoin(s.Anchors[i], s.Anchors[current[0]])
			s.ServeQuiet(s.Anchors[i])
		}
		c := s.Replace(st, current, specs, func(...int) {}, began)
		changes = append(changes, c.Block)
		t.Logf("step %d: removed [%s], added [%s] in block %d (sent at %v, committed by %v); the set from height %d is [%s]", k+1, s.Label(st.Remove), s.Label(st.Add), c.Block, c.Sent.Round(time.Millisecond), time.Since(began).Round(time.Millisecond), c.Block+1, s.Label(c.Next))
		s.Settle(st, c)
		current = c.Next
		time.Sleep(3 * phonePulse)
	}
	last := changes[len(changes)-1]
	for _, p := range []*standPhone{asleep, rebooted} {
		l, err := ledger.Open(filepath.Join(p.dir, ledgerDir), fold.Ed25519P256{})
		if err != nil {
			t.Fatalf("%s: %v", p.name, err)
		}
		if h := l.Height(); h >= changes[0] {
			t.Fatalf("%s holds a ledger at %d, not below the change in block %d: its wake would not cross the change", p.name, h, changes[0])
		}
	}
	if wait := time.Duration(config.Default().Light.ClockDrift) + 5*time.Second - time.Since(rebooted.stopped); wait > 0 {
		time.Sleep(wait)
	}
	type woken struct {
		p            *standPhone
		stale        int64
		fresh, climb time.Duration
	}
	var wakes []woken
	if n, h := frozen.lines.Load(), frozen.status().Height; n != frozenLines || h >= changes[0] {
		t.Fatalf("%s printed %d lines while stopped and stands at height %d before its wake: not a phone asleep below the change in block %d", frozen.name, n-frozenLines, h, changes[0])
	}
	frozen.last.Store(nil)
	frozen.signal(syscall.SIGCONT)
	frozen.signal(syscall.SIGUSR1)
	frozen.poll()
	for deadline := time.Now().Add(5 * time.Second); !frozen.woke.Load(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not report its Wake", frozen.name)
		}
	}
	st, f, c := frozen.wake(s, last, current)
	wakes = append(wakes, woken{frozen, st, f, c})
	asleep.start(&sleepClock{})
	st, f, c = asleep.wake(s, last, current)
	wakes = append(wakes, woken{asleep, st, f, c})
	rebooted.start(rebootClock{boot: fresh.BootID{0xee}})
	st, f, c = rebooted.wake(s, last, current)
	wakes = append(wakes, woken{rebooted, st, f, c})
	live.await("above the change", 30*time.Second, climbed(s, last, current))
	held := frozen.lines.Load()
	time.Sleep(phoneHold)
	select {
	case <-frozen.gone:
		frozen.dump()
		t.Fatalf("%s exited after it woke", frozen.name)
	default:
	}
	if n := frozen.lines.Load() - held; n < int64(phoneHold/time.Second) {
		frozen.dump()
		t.Fatalf("%s printed %d statuses in %v after it woke: not a live core", frozen.name, n, phoneHold)
	}
	var line []string
	for _, w := range wakes {
		line = append(line, fmt.Sprintf("%s fresh %v after it woke, above the change with every new anchor counted after %v", w.p.name, w.fresh.Round(time.Millisecond), w.climb.Round(time.Millisecond)))
		if d := w.p.stale.Load() - w.stale; d != 0 || !w.p.fresh.Load() {
			w.p.dump()
			t.Errorf("%s went stale %d times after it woke, fresh at the end %v", w.p.name, d, w.p.fresh.Load())
		}
	}
	t.Logf("changes in blocks %v; the open phone went stale %d times, at height %d; %s", changes, live.stale.Load(), live.status().Height, strings.Join(line, "; "))
	if live.stale.Load() != 0 || !live.fresh.Load() {
		live.dump()
		t.Errorf("the open phone went stale %d times, fresh at the end %v", live.stale.Load(), live.fresh.Load())
	}
}

func TestPhoneThroughAReplacementOfOneOfTwo(t *testing.T) {
	runPhoneReplacement(t, 3, []int{0, 1}, []anchortest.ReplaceStep{{Remove: []int{1}, Add: []int{2}}})
}

func TestPhoneThroughAReplacementOfTwoOfThree(t *testing.T) {
	runPhoneReplacement(t, 5, []int{0, 1, 2}, []anchortest.ReplaceStep{{Remove: []int{1, 2}, Add: []int{3, 4}}})
}

func TestPhoneThroughAReplacementOfTwoOfThreeOneByOne(t *testing.T) {
	runPhoneReplacement(t, 5, []int{0, 1, 2}, []anchortest.ReplaceStep{{Remove: []int{1}, Add: []int{3}}, {Remove: []int{2}, Add: []int{4}}})
}
