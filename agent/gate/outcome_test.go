package gate

import (
	"bytes"
	"context"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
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
	g, err := New(Config{ChainID: chainID, Rule: params, Timeout: time.Second, SavePath: w.path, Log: log, LogEvery: every}, w.entries(), w.check, w.sets, w.clock,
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
		{"another summary at once", 1, func() { w.anchors[0].silent, w.anchors[0].status = false, 503 }, []string{failedLine + `asked=4 answered=1 counted=0 no_answer=3 http=1 first="https://192.0.2.1:26660: gate: the anchor answered 503"`}},
		{"back to the first summary at once", 1, func() { w.anchors[0].silent, w.anchors[0].status = true, 0 }, []string{silentLine}},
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
		{"not an anchor's certificate", foreign.URL, CodeTLS, "anchortls: not an anchor certificate"},
		{"plain HTTP", "https://" + strings.TrimPrefix(plain.URL, "http://"), CodeUnreachable, "http: server gave HTTP response to HTTPS client"},
		{"nobody listens", "https://" + gone, CodeUnreachable, "dial tcp " + gone + ": connect: connection refused"},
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
