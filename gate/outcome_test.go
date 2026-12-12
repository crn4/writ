package gate

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
)

type logged struct{ buf bytes.Buffer }

func (l *logged) lines() []string {
	s := strings.TrimSpace(l.buf.String())
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func (w *world) logged(t *testing.T, every time.Duration) (*Gate, *logged) {
	t.Helper()
	l := &logged{}
	drop := func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == slog.TimeKey {
			return slog.Attr{}
		}
		return a
	}
	log := slog.New(slog.NewTextHandler(&l.buf, &slog.HandlerOptions{ReplaceAttr: drop}))
	g, err := New(Config{ChainID: chainID, Rule: params, Timeout: time.Second, Drift: time.Minute, SavePath: w.path, Log: log, LogEvery: every}, w.entries(), w.check, w.sets, w.clock,
		func() time.Time { return time.Unix(int64(w.real), 0) })
	if err != nil {
		t.Fatal(err)
	}
	return g, l
}

const failedLine = `level=WARN msg="freshness round failed" `

func TestFailedRoundLog(t *testing.T) {
	cases := []struct {
		name  string
		set   func(w *world)
		below bool
		want  string
	}{
		{"passed", func(*world) {}, false, ""},
		{"all silent", func(w *world) {
			for _, a := range w.anchors {
				a.silent = true
			}
		}, false, `asked=4 answered=0 counted=0 no_answer=4 first="https://192.0.2.1:26660: down"`},
		{"one counted of four", func(w *world) {
			for _, a := range w.anchors[1:] {
				a.silent = true
			}
		}, false, `asked=4 answered=1 counted=1 no_answer=3 first="https://192.0.2.2:26660: down"`},
		{"mixed reasons", func(w *world) {
			w.anchors[0].status = 503
			w.anchors[1].badSig = true
			w.anchors[2].silent = true
			w.anchors[3].lead = params.Lag + 5
		}, false, `asked=4 answered=3 counted=0 no_answer=1 http=1 invalid=1 not_counted=1 first="https://192.0.2.1:26660: gate: the anchor answered 503"`},
		{"pulses older than LAG by the anchors' clocks", func(w *world) {
			for _, a := range w.anchors {
				a.lead = params.Lag + 5
			}
		}, false, `asked=4 answered=4 counted=0 not_counted=4 first="https://192.0.2.1:26660: the pulse is not counted: it is older than LAG by the anchor's own clock"`},
		{"head does not verify", func(w *world) {
			p := w.pulse()
			p.Hash[0] ^= 1
			for _, a := range w.anchors {
				a.stale = resign(w, p)
			}
		}, false, `asked=4 answered=4 counted=0 invalid=4 first="https://192.0.2.1:26660: the pulse's block does not verify: unverified"`},
		{"pulses below this node", func(w *world) {
			w.floor = w.head.Height
			p := w.pulse()
			p.Height -= 3
			p.Hash = w.hash(p.Height)
			for _, a := range w.anchors {
				a.stale = resign(w, p)
			}
		}, false, `asked=4 answered=4 counted=0 behind=4 first="https://192.0.2.1:26660: this node does not know the anchors at the pulse's height"`},
		{"late answers", func(w *world) {
			for _, a := range w.anchors {
				a.during = func() { w.advance(3600) }
			}
		}, false, `asked=4 answered=4 counted=0 late=4 first="https://192.0.2.1:26660: the answer came later than the request timeout by this node's continuous clock"`},
		{"all ahead", func(*world) {}, true, `asked=4 answered=4 counted=0 ahead=4 first="https://192.0.2.1:26660: the pulse is above the blocks this node applied"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			g, l := w.logged(t, time.Minute)
			c.set(w)
			height := w.head.Height
			if c.below {
				height--
			}
			ok, err := g.Round(ctx, w.set, func() uint64 { return height })
			if err != nil {
				t.Fatal(err)
			}
			want := []string(nil)
			if c.want != "" {
				want = []string{failedLine + c.want}
			}
			if got := l.lines(); ok != (c.want == "") || strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Fatalf("passed %v, log:\n%s\nwant:\n%s", ok, strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

func TestFailedRoundLogRepeats(t *testing.T) {
	w := newWorld(t)
	g, l := w.logged(t, time.Minute)
	setSilent := func(on bool) {
		for _, a := range w.anchors {
			a.silent = on
		}
	}
	silentLine := failedLine + `asked=4 answered=0 counted=0 no_answer=4 first="https://192.0.2.1:26660: down"`
	steps := []struct {
		name    string
		advance uint64
		set     func()
		want    []string
	}{
		{"first failure", 0, func() { setSilent(true) }, []string{silentLine}},
		{"the same within a minute", 30, func() {}, nil},
		{"the same again within a minute", 29, func() {}, nil},
		{"the same after a minute", 1, func() {}, []string{silentLine}},
		{"another summary within the minute", 1, func() { w.anchors[0].silent, w.anchors[0].status = false, 503 }, nil},
		{"the other summary once the minute is over", 59, func() {}, []string{failedLine + `asked=4 answered=1 counted=0 no_answer=3 http=1 first="https://192.0.2.1:26660: gate: the anchor answered 503"`}},
		{"back to the first summary within the minute", 1, func() { w.anchors[0].silent, w.anchors[0].status = true, 0 }, nil},
		{"the first summary once the minute is over", 59, func() {}, []string{silentLine}},
		{"a passed round", 1, func() { setSilent(false) }, nil},
		{"failing again right after it", 1, func() { setSilent(true) }, []string{silentLine}},
	}
	for _, s := range steps {
		w.advance(s.advance)
		s.set()
		before := len(l.lines())
		g.Round(ctx, w.set, func() uint64 { return w.head.Height })
		if got := l.lines()[before:]; strings.Join(got, "\n") != strings.Join(s.want, "\n") {
			t.Fatalf("%s: logged\n%s\nwant\n%s", s.name, strings.Join(got, "\n"), strings.Join(s.want, "\n"))
		}
	}
}

func TestCancelledRoundLogsNothing(t *testing.T) {
	w := newWorld(t)
	g, l := w.logged(t, time.Minute)
	for _, a := range w.anchors {
		a.silent = true
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	g.Round(cancelled, w.set, func() uint64 { return w.head.Height })
	if got := l.lines(); len(got) != 0 {
		t.Fatalf("a cancelled round logged %q", got)
	}
}

func TestTransportFailures(t *testing.T) {
	anchorless := &http.Client{Transport: &http.Transport{TLSClientConfig: anchortls.Client(chainID, func() ([]fresh.Anchor, error) { return nil, nil }, time.Now)}}
	foreign := httptest.NewUnstartedServer(http.NotFoundHandler())
	foreign.Config.ErrorLog = log.New(io.Discard, "", 0)
	foreign.StartTLS()
	defer foreign.Close()
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := closed.Addr().String()
	closed.Close()
	cases := []struct {
		name string
		url  string
		code Code
		text string
	}{
		{"not an anchor's certificate", foreign.URL, CodeTLS, foreign.URL + ": anchortls: not an anchor certificate"},
		{"plain HTTP", "https://" + strings.TrimPrefix(plain.URL, "http://"), CodeUnreachable, "https://" + strings.TrimPrefix(plain.URL, "http://") + ": http: server gave HTTP response to HTTPS client"},
		{"nobody listens", "https://" + gone, CodeUnreachable, "https://" + gone + ": dial tcp " + gone + ": connect: connection refused"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := NewHTTP(c.url, anchorless).Ask(ctx, nil)
			if err == nil {
				t.Fatal("asked")
			}
			code := CodeUnreachable
			if handshake(err) {
				code = CodeTLS
			}
			if code != c.code || describe(err) != c.text {
				t.Fatalf("%v %q from %v", code, describe(err), err)
			}
		})
	}
}

func TestBelowTheReferenceLog(t *testing.T) {
	w := newWorld(t)
	g, l := w.logged(t, time.Minute)
	if !round(t, g, w) {
		t.Fatal("the first round failed")
	}
	old := w.pulse()
	for _, a := range w.anchors {
		a.stale = &old
	}
	w.advance(2 * params.TTL)
	w.real -= 2 * params.TTL
	if round(t, g, w) {
		t.Fatal("an old pulse past eps granted")
	}
	want := failedLine + `asked=4 answered=4 counted=0 below_reference=4 first="https://192.0.2.1:26660: the pulse is not counted: its offset is below this node's reference by more than eps"`
	if got := strings.Join(l.lines(), "\n"); got != want {
		t.Fatalf("logged\n%s\nwant\n%s", got, want)
	}
	for i, tr := range g.Tries(nil) {
		if tr.Code != CodeReference || tr.Reason() != "reference" {
			t.Fatalf("anchor %d %+v", i, tr)
		}
	}
	for i, tr := range g.Tries(nil) {
		if tr.Fails != 0 {
			t.Fatalf("anchor %d failed in a round where nothing counted: %+v", i, tr)
		}
	}
	w.anchors[0].stale = nil
	w.advance(params.Window + 1)
	w.real -= params.Window + 1
	if round(t, g, w) {
		t.Fatal("one anchor of four covered the set")
	}
	for i, tr := range g.Tries(nil) {
		want, code := uint32(1), CodeReference
		if i == 0 {
			want, code = 0, CodeOK
		}
		if tr.Fails != want || tr.Code != code {
			t.Fatalf("anchor %d after a round where anchor 0 counted: %+v", i, tr)
		}
	}
}

func TestLogNeedsAnInterval(t *testing.T) {
	w := newWorld(t)
	log := slog.New(slog.DiscardHandler)
	for _, c := range []struct {
		every time.Duration
		ok    bool
	}{{0, false}, {999 * time.Millisecond, false}, {time.Second, true}} {
		_, err := New(Config{ChainID: chainID, Rule: params, Timeout: time.Second, Drift: time.Minute, SavePath: w.path, Log: log, LogEvery: c.every}, w.entries(), w.check, w.sets, w.clock, time.Now)
		if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrConfig) {
			t.Fatalf("log every %v: %v", c.every, err)
		}
	}
	if _, err := New(Config{ChainID: chainID, Rule: params, Timeout: time.Second, Drift: time.Minute, SavePath: w.path}, w.entries(), w.check, w.sets, w.clock, time.Now); err != nil {
		t.Fatalf("no log: %v", err)
	}
}

func TestSecondClockReadingFails(t *testing.T) {
	w := newWorld(t)
	g, l := w.logged(t, time.Minute)
	for _, a := range w.anchors[1:] {
		a.silent = true
	}
	w.anchors[0].during = func() { w.clock.failNext = true }
	if round(t, g, w) {
		t.Fatal("a round passed without a second reading")
	}
	if tr := g.Tries(nil)[0]; tr.Code != CodeNone || tr.OK != 0 {
		t.Fatalf("anchor 0 %+v", tr)
	}
	want := failedLine + `asked=4 answered=0 counted=0 no_answer=3 other=1 first="https://192.0.2.1:26660: clock broken"`
	if got := strings.Join(l.lines(), "\n"); got != want {
		t.Fatalf("logged\n%s\nwant\n%s", got, want)
	}
}

func TestHandshakeAndAnswered(t *testing.T) {
	wrap := func(err error) error { return &url.Error{Op: "Post", URL: "https://192.0.2.1:26660/fresh", Err: err} }
	cases := []struct {
		name string
		err  error
		tls  bool
	}{
		{"record header", wrap(tls.RecordHeaderError{Msg: "bad"}), true},
		{"certificate verification", wrap(&tls.CertificateVerificationError{Err: errors.New("bad")}), true},
		{"remote alert", wrap(&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}), true},
		{"local alert", wrap(&net.OpError{Op: "local error", Err: errors.New("tls: internal error")}), true},
		{"not an anchor certificate", wrap(anchortls.ErrCert), true},
		{"malformed binding", wrap(anchortls.ErrBinding), true},
		{"binding of another chain", wrap(anchortls.ErrChain), true},
		{"not an anchor of the set", wrap(anchortls.ErrAnchor), true},
		{"binding expired", wrap(anchortls.ErrExpired), true},
		{"refused", wrap(&net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connect: connection refused")}), false},
		{"timeout", wrap(context.DeadlineExceeded), false},
	}
	for _, c := range cases {
		if handshake(c.err) != c.tls {
			t.Fatalf("%s: tls %v", c.name, !c.tls)
		}
	}
	for c := range classes {
		var o outcome
		o.firstAt = 1
		o.add(0, "a", miss{class: c, err: errors.New("x")})
		want := c != classNoAnswer && c != classTLS && c != classOther
		if o.asked != 1 || (o.answered == 1) != want || o.by[c] != 1 {
			t.Fatalf("%s: %+v", classNames[c], o)
		}
	}
}

func TestDescribe(t *testing.T) {
	src := &net.TCPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 51234}
	dst := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 9), Port: 26660}
	read := &net.OpError{Op: "read", Net: "tcp", Source: src, Addr: dst, Err: errors.New("connection reset by peer")}
	dns := &net.DNSError{Err: "read udp 10.0.0.2:40000->10.0.0.1:53: i/o timeout", Name: "anchor.example", Server: "10.0.0.1:53", IsTimeout: true}
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"source port dropped", &url.Error{Op: "Post", URL: "https://192.0.2.9:26660/fresh", Err: read}, "https://192.0.2.9:26660: read tcp 192.0.2.9:26660: connection reset by peer"},
		{"lookup timeout", &url.Error{Op: "Post", URL: "https://anchor.example:26660/fresh", Err: &net.OpError{Op: "dial", Net: "tcp", Err: dns}}, "https://anchor.example:26660: dial tcp: lookup anchor.example: timeout"},
		{"no such host", &net.DNSError{Err: "no such host", Name: "x.example", IsNotFound: true}, "lookup x.example: no such host"},
		{"temporary", &net.DNSError{Err: "server misbehaving", Name: "x.example", IsTemporary: true}, "lookup x.example: temporary failure"},
		{"head check keeps its prefix and source", headFailed(&url.Error{Op: "Get", URL: "https://192.0.2.7:26657/block?height=5", Err: read}),
			"the pulse's block does not verify: https://192.0.2.7:26657: read tcp 192.0.2.9:26660: connection reset by peer"},
		{"head check wrapped twice", headFailed(fmt.Errorf("%w: %w", errors.New("follow: no anchor gave the block"), errors.Join(
			&url.Error{Op: "Get", URL: "https://192.0.2.7:26657/block?height=5", Err: read},
			&url.Error{Op: "Get", URL: "https://anchor.example:26657/block?height=5", Err: &net.OpError{Op: "dial", Net: "tcp", Err: dns}}))),
			"the pulse's block does not verify: follow: no anchor gave the block: https://192.0.2.7:26657: read tcp 192.0.2.9:26660: connection reset by peer\nhttps://anchor.example:26657: dial tcp: lookup anchor.example: timeout"},
		{"a zoned source", errors.New("read tcp [fe80::1%Wi-Fi_2]:51000->[fe80::7%Wi-Fi_2]:26657: i/o timeout"), "read tcp [fe80::7%Wi-Fi_2]:26657: i/o timeout"},
		{"head check wrapped as text", headFailed(fmt.Errorf("follow: the witness withheld the block: %v", &url.Error{Op: "Get", URL: "https://[2001:db8::7]:26657/block", Err: &net.OpError{Op: "read", Net: "tcp",
			Source: &net.TCPAddr{IP: net.ParseIP("2001:db8::2"), Port: 51000}, Addr: &net.TCPAddr{IP: net.ParseIP("2001:db8::7"), Port: 26657}, Err: errors.New("i/o timeout")}})),
			"the pulse's block does not verify: follow: the witness withheld the block: Get \"https://[2001:db8::7]:26657/block\": read tcp [2001:db8::7]:26657: i/o timeout"},
	}
	for _, c := range cases {
		if got := describe(c.err); got != c.want {
			t.Fatalf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestLateAnswerIsNoFaultOfTheAnchor(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	w.anchors[0].during = func() { w.advance(3600) }
	for _, a := range w.anchors[2:] {
		a.silent = true
	}
	for range 3 {
		w.advance(5)
		g.Round(ctx, w.set, func() uint64 { return w.head.Height })
	}
	tries := g.Tries(nil)
	if tries[0].Code != CodeLate || tries[0].Fails != 0 || tries[1].Code != CodeOK || tries[2].Fails == 0 {
		t.Fatalf("tries %+v", tries)
	}
}

func TestClockBackDuringTheRequestIsLate(t *testing.T) {
	w := newWorld(t)
	g := w.gate(t)
	w.anchors[0].during = func() { w.clock.now -= 5 }
	for _, a := range w.anchors[1:] {
		a.silent = true
	}
	g.Round(ctx, w.set, func() uint64 { return w.head.Height })
	if tr := g.Tries(nil)[0]; tr.Code != CodeLate {
		t.Fatalf("anchor 0 %+v", tr)
	}
}

func TestFailureAfterASleepIsLate(t *testing.T) {
	gap := uint64(fresh.Answered(time.Second) / time.Second)
	deadline := &url.Error{Op: "Post", URL: "https://192.0.2.1:26660/fresh", Err: context.DeadlineExceeded}
	for _, c := range []struct {
		name string
		set  func(a *anchor)
		gap  uint64
		code Code
	}{
		{"a deadline at the wake-up", func(a *anchor) { a.err = deadline }, gap, CodeNone},
		{"no answer at the wake-up", func(a *anchor) { a.silent = true }, gap, CodeNone},
		{"a status at the wake-up", func(a *anchor) { a.status = 503 }, gap, CodeNone},
		{"a deadline within the bound", func(a *anchor) { a.err = deadline }, gap - 1, CodeUnreachable},
		{"no answer within the bound", func(a *anchor) { a.silent = true }, gap - 1, CodeUnreachable},
		{"a status within the bound", func(a *anchor) { a.status = 503 }, gap - 1, CodeHTTP},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			g, l := w.logged(t, time.Second)
			for _, a := range w.anchors[2:] {
				a.silent = true
			}
			rounds := func() {
				w.anchors[0].asks = 0
				for i := 0; i < 64 && w.anchors[0].asks == 0; i++ {
					w.advance(5)
					g.Round(ctx, w.set, func() uint64 { return w.head.Height })
				}
			}
			rounds()
			before := g.Tries(nil)[0]
			if before.Code != CodeOK {
				t.Fatalf("anchor 0 before the failure: %+v", before)
			}
			c.set(w.anchors[0])
			w.anchors[0].during = func() { w.advance(c.gap) }
			rounds()
			tries := g.Tries(nil)
			if w.anchors[0].asks != 1 || tries[1].Code != CodeOK {
				t.Fatalf("asked %d times, tries %+v", w.anchors[0].asks, tries)
			}
			if c.code == CodeNone && tries[0] != before {
				t.Fatalf("a failure after a sleep changed the anchor's entry: %+v, was %+v", tries[0], before)
			}
			if c.code != CodeNone && (tries[0].Code != c.code || tries[0].Fails != 1) {
				t.Fatalf("a failure within the bound: %+v", tries[0])
			}
			if got := strings.Join(l.lines(), "\n"); c.code == CodeNone && strings.Contains(got, " late=") {
				t.Fatalf("a failure after a sleep logged as a late answer:\n%s", got)
			}
		})
	}
}

func TestFailureAfterASleepInAFailedRound(t *testing.T) {
	w := newWorld(t)
	g, l := w.logged(t, time.Second)
	round(t, g, w)
	before := g.Tries(nil)[0]
	if before.Code != CodeOK && before.Code != CodeNone {
		t.Fatalf("anchor 0 before the failure: %+v", before)
	}
	for _, a := range w.anchors[1:] {
		a.silent = true
	}
	w.anchors[0].silent = true
	w.anchors[0].during = func() { w.advance(uint64(fresh.Answered(time.Second) / time.Second)) }
	w.advance(params.TTL)
	l.buf.Reset()
	if round(t, g, w) {
		t.Fatal("a round passed without an answer")
	}
	if tr := g.Tries(nil)[0]; tr != before {
		t.Fatalf("a failure after a sleep changed the anchor's entry: %+v, was %+v", tr, before)
	}
	got := strings.Join(l.lines(), "\n")
	if !strings.Contains(got, " no_answer=4 ") || strings.Contains(got, " late=") || !strings.Contains(got, " asked=4 answered=0 ") {
		t.Fatalf("logged\n%s", got)
	}
}

func TestUnsentRequestIsNotAsked(t *testing.T) {
	w := newWorld(t)
	g, l := w.logged(t, time.Minute)
	for _, a := range w.anchors {
		a.silent = true
	}
	calls := 0
	g.Round(ctx, w.set, func() uint64 {
		if calls++; calls == 1 {
			w.clock.failNext = true
		}
		return w.head.Height
	})
	asks := 0
	for _, a := range w.anchors {
		asks += a.asks
	}
	want := failedLine + `asked=3 answered=0 counted=0 no_answer=3 other=1 first=`
	if got := strings.Join(l.lines(), "\n"); asks != 3 || !strings.HasPrefix(got, want) {
		t.Fatalf("%d asks, logged\n%s\nwant the prefix\n%s", asks, got, want)
	}
}
