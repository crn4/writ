package gate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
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
	params  = fresh.RuleParams{TTL: 60, Eps: 40, Lag: 20, Window: 3600, PPM: 100, Trust: 30 * 86400}
)

type clock struct {
	now      uint64
	boot     fresh.BootID
	failNext bool
}

func (c *clock) Seconds() (uint64, error) {
	if c.failNext {
		c.failNext = false
		return 0, errors.New("clock broken")
	}
	return c.now, nil
}

func (c *clock) Boot() (fresh.BootID, error) { return c.boot, nil }

type anchor struct {
	w      *world
	key    sig.PrivateKey
	id     op.KeyID
	silent bool
	badSig bool
	status int
	lead   uint64
	stale  *fresh.Pulse
	during func()
	err    error
	asks   int
	late   int
}

func (a *anchor) Ask(_ context.Context, req []byte) ([]byte, error) {
	if a.during != nil {
		a.during()
	}
	a.asks++
	if a.w.climbed {
		a.late++
	}
	if a.err != nil {
		return nil, a.err
	}
	if a.silent {
		return nil, errors.New("down")
	}
	if a.status != 0 {
		return nil, HTTPStatus(a.status)
	}
	_, nonce, err := fresh.DecodeAnyRequest(req)
	if err != nil {
		return nil, errors.New("bad request")
	}
	p := a.w.pulse()
	if a.stale != nil {
		p = *a.stale
	}
	ans := fresh.Answer{Anchor: a.id, Pulse: p, Clock: a.w.real + a.w.future + a.lead}
	d := p.Digest()
	if ans.Sig, err = a.key.Sign(rand.Reader, fresh.AppendAnswerMessage(nil, chainID, &nonce, &d, ans.Clock)); err != nil {
		return nil, err
	}
	if a.badSig {
		ans.Sig[0] ^= 1
	}
	return ans.Append(nil), nil
}

type world struct {
	head    fresh.Head
	pulseAt uint64
	real    uint64
	anchors []*anchor
	set     []fresh.Anchor
	signers []fresh.Signer
	clock   *clock
	path    string
	asked   []uint64
	future  uint64
	g       *Gate
	seen    []time.Time
	floor   uint64
	beyond  uint64
	inCheck func()
	timeout time.Duration
	after   []fresh.Signer
	climbed bool
	applied uint64
	drift   time.Duration
	live    []bool
}

func newWorld(t *testing.T) *world {
	w := &world{head: fresh.Head{Height: 10, Time: 1_800_000_000}, pulseAt: 1_800_000_000, real: 1_800_000_000,
		clock: &clock{now: 100, boot: fresh.BootID{1}}, path: filepath.Join(t.TempDir(), "fresh")}
	for i := range 4 {
		s := sha256.Sum256([]byte{byte(i)})
		k, err := sig.NewPrivateKey(sig.Ed25519, s[:])
		if err != nil {
			t.Fatal(err)
		}
		p := k.Public()
		pk, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
		a := &anchor{w: w, key: k, id: pk.ID()}
		w.anchors = append(w.anchors, a)
		w.set = append(w.set, fresh.Anchor{ID: a.id, Key: p})
		w.signers = append(w.signers, fresh.Signer{Anchor: fresh.Anchor{ID: a.id, Key: p}, Power: 1})
	}
	return w
}

func (w *world) hash(height uint64) [32]byte {
	return sha256.Sum256([]byte{byte(height)})
}

func (w *world) pulse() fresh.Pulse {
	p := fresh.Pulse{Height: w.head.Height, Hash: w.hash(w.head.Height)}
	for _, a := range sortedAnchors(w.anchors) {
		s, _ := a.key.Sign(rand.Reader, fresh.AppendPulseMessage(nil, chainID, p.Height, &p.Hash, w.pulseAt))
		p.Sigs = append(p.Sigs, fresh.Signed{Anchor: a.id, Time: w.pulseAt, Sig: s})
	}
	return p
}

func sortedAnchors(as []*anchor) []*anchor {
	out := append([]*anchor(nil), as...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if string(out[j].id[:]) < string(out[i].id[:]) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func (w *world) check(height uint64, hash [32]byte) (fresh.Head, error) {
	if w.g != nil {
		w.seen = append(w.seen, w.g.Now())
	}
	if f := w.inCheck; f != nil {
		w.inCheck = nil
		f()
	}
	if w.g != nil {
		w.live = append(w.live, w.g.Live())
	}
	if height < w.head.Height || height > w.head.Height+w.beyond || hash != w.hash(height) {
		return fresh.Head{}, errors.New("unverified")
	}
	if w.after != nil {
		w.climbed = true
	}
	return fresh.Head{Height: height, Time: w.head.Time}, nil
}

func (w *world) sets(after uint64) ([]fresh.Signer, bool) {
	w.asked = append(w.asked, after)
	if w.climbed {
		return w.after, true
	}
	return w.signers, after+1 >= w.floor
}

func (w *world) entries() []Entry {
	var es []Entry
	for i, a := range w.anchors {
		es = append(es, Entry{Name: fmt.Sprintf("https://192.0.2.%d:26660", i+1), Endpoint: a})
	}
	return es
}

func (w *world) gate(t *testing.T) *Gate {
	t.Helper()
	es := w.entries()
	timeout := time.Second
	if w.timeout > 0 {
		timeout = w.timeout
	}
	drift := time.Minute
	if w.drift > 0 {
		drift = w.drift
	}
	g, err := New(Config{ChainID: chainID, Rule: params, Timeout: timeout, SavePath: w.path, Drift: drift}, es, w.check, w.sets, w.clock,
		func() time.Time { return time.Unix(int64(w.real), 0) })
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func (w *world) advance(seconds uint64) {
	w.clock.now += seconds
	w.real += seconds
	w.pulseAt += seconds
}

func round(t *testing.T, g *Gate, w *world) bool {
	t.Helper()
	ok, err := g.Round(ctx, w.set, func() uint64 { return w.head.Height })
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func TestCoverage(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	for _, a := range w.anchors[1:] {
		a.silent = true
	}
	if round(t, g, w) || g.Fresh() {
		t.Fatal("one anchor of four covered the set")
	}
	w.anchors[1].silent = false
	w.advance(5)
	if !round(t, g, w) || !g.Fresh() || g.Left() != time.Duration(params.TTL)*time.Second {
		t.Fatal("two anchors of four did not cover")
	}
}

func TestOldPulseAfterAGrant(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	if !round(t, g, w) {
		t.Fatal("the first round failed")
	}
	old := w.pulse()
	for _, a := range w.anchors {
		a.stale = &old
	}
	w.advance(params.TTL / 2)
	w.real -= params.TTL / 2
	if !round(t, g, w) {
		t.Fatal("a pulse within eps by the reference failed")
	}
	w.advance(params.TTL)
	w.real -= params.TTL
	if round(t, g, w) {
		t.Fatal("an old pulse past eps granted")
	}
	w.advance(params.TTL)
	if g.Fresh() {
		t.Fatal("fresh past the TTL on old pulses")
	}
}

func TestStalePulseByTheAnchorsClock(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	w.real += params.Lag + 1
	if round(t, g, w) {
		t.Fatal("a pulse older than LAG by its anchors' clocks granted")
	}
}

func TestRebootAndNow(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	round(t, g, w)
	w.advance(30)
	if now := g.Now(); now.Unix() != int64(w.pulseAt) {
		t.Fatalf("now %v, want the pulse projected to %d", now.Unix(), w.pulseAt)
	}
	w.clock.boot, w.clock.now = fresh.BootID{2}, 5
	if g.Fresh() {
		t.Fatal("fresh across a reboot")
	}
	again := w.gate(t)
	if again.Fresh() || again.Now().Unix() < int64(w.head.Time) {
		t.Fatal("a restarted gate is fresh or its now is behind the last grant")
	}
	w.advance(5)
	if !round(t, again, w) || !again.Fresh() {
		t.Fatal("the first round after a reboot did not grant")
	}
}

func TestDamagedSaveStartsEmpty(t *testing.T) {
	w := newWorld(t)
	if err := os.WriteFile(w.path, []byte{1, 2, 3}, 0o600); err != nil {
		t.Fatal(err)
	}
	g := w.gate(t)
	if !g.Damaged() || g.Fresh() {
		t.Fatal("a damaged save was not reported")
	}
	if !round(t, g, w) {
		t.Fatal("a damaged save blocks the first round")
	}
}

func TestFailedRoundWaitsForABlock(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	for _, a := range w.anchors {
		a.silent = true
	}
	round(t, g, w)
	if g.Due(w.head.Height) {
		t.Fatal("a failed round is retried before a new block")
	}
	if !g.Due(w.head.Height + 1) {
		t.Fatal("a failed round is not retried after a new block")
	}
	w.clock.now += 2
	if !g.Due(w.head.Height) {
		t.Fatal("a failed round is not retried after twice the request timeout")
	}
}

func TestNotAppliedNoGrant(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	ok, err := g.Round(ctx, w.set, func() uint64 { return w.head.Height - 1 })
	if err != nil || ok {
		t.Fatal("granted before the pulse's head was applied")
	}
}

func TestLeftAndLastRound(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	if at, ok := g.LastRound(); g.Left() != 0 || !at.IsZero() || ok {
		t.Fatal("a new node has time left or a round")
	}
	round(t, g, w)
	w.clock.now += 7
	if got := g.Left(); got != time.Duration(params.TTL-7)*time.Second {
		t.Fatalf("left %v", got)
	}
	if at, ok := g.LastRound(); !ok || at.Unix() != int64(w.real) {
		t.Fatalf("last round %v %v", at, ok)
	}
}

func TestBadAnswerSignatureDoesNotCount(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	for _, a := range w.anchors[2:] {
		a.silent = true
	}
	w.anchors[1].badSig = true
	if round(t, g, w) {
		t.Fatal("an answer with a bad signature counted toward coverage")
	}
}

func TestNewerTrustDropsTheOldGrant(t *testing.T) {
	w := newWorld(t)
	round(t, w.gate(t), w)
	es := w.entries()
	for _, c := range []struct {
		trusted uint64
		kept    bool
	}{{w.head.Height, true}, {w.head.Height + 1, false}} {
		g, err := New(Config{ChainID: chainID, Rule: params, Timeout: time.Second, Drift: time.Minute, SavePath: w.path, Trusted: c.trusted}, es, w.check, w.sets, w.clock,
			func() time.Time { return time.Unix(int64(w.real), 0) })
		if err != nil {
			t.Fatal(err)
		}
		if got := g.rule.State().Grant.OK; got != c.kept {
			t.Fatalf("trusted %d: grant kept %v", c.trusted, got)
		}
	}
}

func TestAnAnchorsClockDoesNotMoveNow(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	w.future = 40 * 86400
	w.g = g
	before := g.Now()
	round(t, g, w)
	for _, at := range w.seen {
		if at.Unix() > int64(w.pulseAt) {
			t.Fatalf("while checking an answer now was %v, past the pulse %d", at, w.pulseAt)
		}
	}
	if len(w.seen) == 0 {
		t.Fatal("no header was checked")
	}
	if now := g.Now(); now.Unix() > int64(w.pulseAt) || now.Before(before) {
		t.Fatalf("an anchor's clock far ahead moved now to %v", now)
	}
}

func TestCountedWithoutAGrantSurvivesARestart(t *testing.T) {
	w := newWorld(t)
	for _, a := range w.anchors[1:] {
		a.silent = true
	}
	if round(t, w.gate(t), w) {
		t.Fatal("one anchor of four granted")
	}
	w.anchors[0].silent, w.anchors[1].silent = true, false
	if !round(t, w.gate(t), w) {
		t.Fatal("an answer counted before a restart was lost")
	}
}

func TestSetsForTheBlockAfterTheHead(t *testing.T) {
	w := newWorld(t)
	round(t, w.gate(t), w)
	for _, h := range w.asked {
		if h != w.head.Height-1 {
			t.Fatalf("the pulse's weights were taken after %d, want %d", h, w.head.Height-1)
		}
	}
}

func TestPastTheTrustingPeriodNeedsAPerson(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	if !round(t, g, w) {
		t.Fatal("the first round failed")
	}
	w.advance(params.Trust + 10)
	w.head = fresh.Head{Height: 11, Time: w.pulseAt}
	ok, err := g.Round(ctx, w.set, func() uint64 { return w.head.Height })
	if ok || !errors.Is(err, fresh.ErrTrust) || g.Fresh() {
		t.Fatalf("an answer past the trusting period of the grant: %v %v", ok, err)
	}
}

func TestAnchorTries(t *testing.T) {
	cases := []struct {
		name   string
		set    func(w *world, a *anchor)
		below  bool
		code   Code
		status uint16
		ok     bool
		fails  uint32
	}{
		{"counted", func(*world, *anchor) {}, false, CodeOK, 0, true, 0},
		{"silent", func(_ *world, a *anchor) { a.silent = true }, false, CodeUnreachable, 0, false, 1},
		{"unsynchronized", func(_ *world, a *anchor) { a.status = 503 }, false, CodeHTTP, 503, false, 1},
		{"another status", func(_ *world, a *anchor) { a.status = 404 }, false, CodeHTTP, 404, false, 1},
		{"bad signature", func(_ *world, a *anchor) { a.badSig = true }, false, CodeInvalid, 0, false, 1},
		{"head does not verify", func(w *world, a *anchor) { p := w.pulse(); p.Hash[0] ^= 1; a.stale = resign(w, p) }, false, CodeInvalid, 0, false, 1},
		{"pulse behind its clock", func(_ *world, a *anchor) { a.lead = params.Lag + 5 }, false, CodeStale, 0, false, 1},
		{"pulse below this node", func(w *world, a *anchor) {
			w.floor = w.head.Height
			p := w.pulse()
			p.Height -= 3
			p.Hash = w.hash(p.Height)
			a.stale = resign(w, p)
		}, false, CodeStale, 0, false, 1},
		{"ahead of this node", func(*world, *anchor) {}, true, CodeAhead, 0, false, 0},
		{"ahead while another anchor counts", func(w *world, a *anchor) {
			w.beyond = 1
			p := w.pulse()
			p.Height++
			p.Hash = w.hash(p.Height)
			a.stale = resign(w, p)
		}, false, CodeAhead, 0, false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			g := w.gate(t)
			for _, a := range w.anchors[2:] {
				a.silent = true
			}
			c.set(w, w.anchors[0])
			height := w.head.Height
			if c.below {
				height--
			}
			if _, err := g.Round(ctx, w.set, func() uint64 { return height }); err != nil {
				t.Fatal(err)
			}
			tries := g.Tries(nil)
			if len(tries) != 4 {
				t.Fatalf("%d tries", len(tries))
			}
			got, now := tries[0], int64(w.real)
			if got.At != now || got.Code != c.code || got.Status != c.status || (got.OK == now) != c.ok || got.Fails != c.fails {
				t.Fatalf("anchor 0: %+v", got)
			}
		})
	}
}

func resign(w *world, p fresh.Pulse) *fresh.Pulse {
	p.Sigs = nil
	for _, a := range sortedAnchors(w.anchors) {
		s, _ := a.key.Sign(rand.Reader, fresh.AppendPulseMessage(nil, chainID, p.Height, &p.Hash, w.pulseAt))
		p.Sigs = append(p.Sigs, fresh.Signed{Anchor: a.id, Time: w.pulseAt, Sig: s})
	}
	return &p
}

func TestAnchorTriesCountFailuresOnlyWhileOnline(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	round(t, g, w)
	for _, a := range w.anchors {
		a.silent = true
	}
	for range 3 {
		w.advance(params.TTL / 2)
		round(t, g, w)
	}
	for i, tr := range g.Tries(nil) {
		if tr.Code != CodeUnreachable || tr.Fails != 0 {
			t.Fatalf("offline rounds raised anchor %d: %+v", i, tr)
		}
	}
	w.anchors[0].silent = false
	w.advance(params.TTL / 2)
	round(t, g, w)
	now := int64(w.real)
	for i, tr := range g.Tries(nil) {
		want := uint32(0)
		if i > 0 && tr.At == now {
			want = 1
		}
		if tr.Fails != want {
			t.Fatalf("anchor %d after a round with a counted answer: %+v", i, tr)
		}
	}
}

func TestAnchorTriesIgnoreACancelledRound(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	for _, a := range w.anchors {
		a.silent = true
	}
	g.Round(cancelled, w.set, func() uint64 { return w.head.Height })
	for i, tr := range g.Tries(nil) {
		if tr != (Try{Name: tr.Name}) {
			t.Fatalf("a cancelled round recorded anchor %d: %+v", i, tr)
		}
	}
}

func TestAnchorTriesKeepTheLastSuccess(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	for _, a := range w.anchors[2:] {
		a.silent = true
	}
	round(t, g, w)
	first := g.Tries(nil)[0].OK
	if first != int64(w.real) {
		t.Fatalf("the first round did not count anchor 0: %+v", g.Tries(nil)[0])
	}
	w.anchors[0].badSig = true
	asked := uint32(0)
	for i := 0; asked < 2; i++ {
		if i == 200 {
			t.Fatal("anchor 0 was not asked twice in 200 rounds")
		}
		w.advance(params.TTL / 2)
		round(t, g, w)
		if g.Tries(nil)[0].At == int64(w.real) {
			asked++
		}
	}
	got := g.Tries(nil)[0]
	if got.Code != CodeInvalid || got.OK != first || got.Fails != asked {
		t.Fatalf("after %d failed asks: %+v", asked, got)
	}
	w.anchors[0].badSig = false
	for i := 0; g.Tries(nil)[0].Code != CodeOK; i++ {
		if i == 200 {
			t.Fatal("anchor 0 was not asked again in 200 rounds")
		}
		w.advance(params.TTL / 2)
		round(t, g, w)
	}
	if got = g.Tries(nil)[0]; got.OK != int64(w.real) || got.Fails != 0 {
		t.Fatalf("after a success: %+v", got)
	}
}

func TestAnchorTriesDoNotChangeRounds(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		var buf []Try
		for {
			select {
			case <-stop:
				return
			default:
				buf = g.Tries(buf)
			}
		}
	}()
	for i := range 20 {
		w.anchors[i%4].silent = i%3 == 0
		if !round(t, g, w) {
			t.Fatalf("round %d failed", i)
		}
		w.advance(params.TTL / 2)
	}
	close(stop)
	<-done
}

func TestTimedPerBoot(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	if g.Timed() {
		t.Fatal("timed before any round")
	}
	round(t, g, w)
	if !g.Timed() {
		t.Fatal("not timed after a grant")
	}
	w.clock.boot = fresh.BootID{2}
	if g.Timed() {
		t.Fatal("timed on another boot")
	}
	reopened := w.gate(t)
	if reopened.Timed() {
		t.Fatal("timed on another boot after reopening the saved state")
	}
	w.advance(5)
	round(t, reopened, w)
	if !reopened.Timed() {
		t.Fatal("not timed after the boot's first grant")
	}
}

func TestLateAnswer(t *testing.T) {
	cases := []struct {
		name       string
		timeout    time.Duration
		ask, check uint64
		counted    bool
	}{
		{"on time", time.Second, 0, 0, true},
		{"within the timeout", time.Second, 2, 0, true},
		{"past the timeout", time.Second, 3, 0, false},
		{"within a timeout of 1.5 s, rounded up", 1500 * time.Millisecond, 3, 0, true},
		{"past a timeout of 1.5 s, rounded up", 1500 * time.Millisecond, 4, 0, false},
		{"an hour of sleep during the request", time.Second, 3600, 0, false},
		{"an hour inside the header check", time.Second, 0, 3600, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.timeout = c.timeout
			g := w.gate(t)
			if !round(t, g, w) {
				t.Fatal("the first round failed")
			}
			w.advance(params.TTL / 2)
			saved, err := load(w.path)
			if err != nil {
				t.Fatal(err)
			}
			for _, a := range w.anchors[1:] {
				a.silent = true
			}
			w.anchors[0].during = func() { w.advance(c.ask) }
			if c.check > 0 {
				w.inCheck = func() { w.advance(c.check) }
			}
			g.Round(ctx, w.set, func() uint64 { return w.head.Height })
			tr := g.Tries(nil)[0]
			if (tr.Code == CodeOK) != c.counted || !c.counted && tr.Code != CodeLate {
				t.Fatalf("anchor 0 %+v, want counted %v", tr, c.counted)
			}
			if !c.counted {
				after, err := load(w.path)
				if err != nil || after.Ref != saved.Ref || g.rule.State().Ref != saved.Ref {
					t.Fatalf("a late answer moved the reference: %+v, saved %+v, was %+v (%v)", g.rule.State().Ref, after.Ref, saved.Ref, err)
				}
			}
			for _, a := range w.anchors {
				a.silent, a.during = false, nil
			}
			w.inCheck = nil
			w.advance(5)
			if !round(t, g, w) {
				t.Fatal("an honest round after it failed")
			}
		})
	}
}

func TestPulseAfterASetChange(t *testing.T) {
	for _, tc := range []struct {
		name    string
		granted bool
		reboot  bool
		at      uint64
		ahead   uint64
		counted bool
	}{
		{name: "no saved grant", at: 20},
		{name: "a grant on this boot", granted: true, at: 20, counted: true},
		{name: "a grant before a reboot", granted: true, reboot: true, at: 20, counted: true},
		{name: "a pulse at the applied height", granted: true, reboot: true, at: 10},
		{name: "a head later than the pulse by more than the drift", granted: true, reboot: true, at: 20, ahead: 61},
		{name: "a head later than the pulse by the drift", granted: true, reboot: true, at: 20, ahead: 60, counted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.anchors, w.set, w.signers = w.anchors[:3], w.set[:3], w.signers[:3]
			w.drift = time.Minute
			g := w.gate(t)
			if tc.granted && !round(t, g, w) {
				t.Fatal("the first round failed")
			}
			if tc.reboot {
				w.clock.boot = fresh.BootID{2}
				g = w.gate(t)
			}
			w.advance(3600)
			w.anchors = w.anchors[:2]
			w.after = w.signers[:2]
			applied := w.head.Height
			w.head = fresh.Head{Height: tc.at, Time: w.pulseAt + tc.ahead}
			w.g = g
			ok, err := g.Round(ctx, w.set, func() uint64 {
				if w.climbed {
					return w.head.Height
				}
				return applied
			})
			if err != nil {
				t.Fatal(err)
			}
			if ok != tc.counted || g.Fresh() != tc.counted {
				t.Fatalf("round %v fresh %v, want %v", ok, g.Fresh(), tc.counted)
			}
			if tc.at > applied && w.climbed != tc.granted {
				t.Fatalf("the pulse above the applied blocks checked %v with a saved grant %v", w.climbed, tc.granted)
			}
			if tc.at > applied && tc.granted && (len(w.live) == 0 || w.live[0] != (tc.granted && !tc.reboot)) {
				t.Fatalf("the climb past the set change ran with live times %v", w.live)
			}
		})
	}
}

func TestLiveWhileCheckingAKnownPulse(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	w.g = g
	if g.Live() {
		t.Fatal("live before any pulse")
	}
	if !round(t, g, w) || len(w.live) == 0 || !w.live[0] {
		t.Fatalf("a pulse verified by the known set was checked without a live time: %v", w.live)
	}
}

func TestNewRefusesNoDrift(t *testing.T) {
	w := newWorld(t)
	if _, err := New(Config{ChainID: chainID, Rule: params, Timeout: time.Second, SavePath: w.path}, w.entries(), w.check, w.sets, w.clock, time.Now); !errors.Is(err, ErrConfig) {
		t.Fatalf("a gate without the clock drift: %v", err)
	}
}
