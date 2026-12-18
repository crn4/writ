package follow

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
)

func (c *testChain) below(t *testing.T, dir string, h int64) {
	t.Helper()
	l := c.ledgerIn(dir)
	for i := int64(1); i <= h; i++ {
		if err := l.ApplyAt(uint64(i), c.txs[i], uint64(c.headers[i].Time.Unix())); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBootBeside(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	foreign := root
	foreign.Hash[0] ^= 1
	const old = 3
	stopped, stop := context.WithCancel(ctx)
	stop()
	for _, tc := range []struct {
		name   string
		src    *snapSource
		root   Trust
		max    uint64
		now    func() time.Time
		ctx    context.Context
		marker bool
		refuse bool
		want   error
	}{
		{"replaced", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 512}, root, 0, nil, nil, false, false, nil},
		{"no snapshot below the trusted block", &snapSource{source: &source{c: c}}, root, 0, nil, nil, false, false, ErrNoSnapshot},
		{"a snapshot above the size cap", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}, root, uint64(len(honest) - 1), nil, nil, false, false, ErrLarge},
		{"another block at the trusted height", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}, foreign, 0, nil, nil, false, false, ErrRoot},
		{"the clock past the trusting period", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}, root, 0, func() time.Time { return c.now().Add(trust) }, nil, false, false, ErrExpired},
		{"the clock behind the blocks", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}, root, 0, func() time.Time { return c.now().Add(-time.Hour) }, nil, false, false, ErrSource},
		{"a stopped start", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}, root, 0, nil, stopped, false, false, context.Canceled},
		{"a crash in the last attempt", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}, root, 0, nil, nil, true, false, ErrTried},
		{"no anchor answers", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20, err: errors.New("down")}, root, 0, nil, nil, false, false, ErrBusy},
		{"the saved head cannot be removed", &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}, root, 0, nil, nil, false, true, ErrInstall},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, dir := c.boot(t, tc.root, tc.src)
			b.Beside = true
			tc.src.marker = b.marker()
			c.below(t, dir, old)
			if tc.max > 0 {
				b.Max = tc.max
			}
			if tc.now != nil {
				b.Now = tc.now
			}
			run := ctx
			if tc.ctx != nil {
				run = tc.ctx
			}
			if tc.marker {
				if err := b.mark(0, true); err != nil {
					t.Fatal(err)
				}
			}
			before := false
			b.Before = func() error {
				before = true
				if l := opened(t, dir); l.Height() != old {
					t.Errorf("the ledger is at %d before the swap, want %d", l.Height(), old)
				}
				if l := opened(t, b.staging()); int64(l.Height()) != tc.root.Height {
					t.Errorf("the new ledger is at %d before the swap, want %d", l.Height(), tc.root.Height)
				}
				absent(t, dir+".old")
				if tc.refuse {
					return errors.New("the head stays")
				}
				return nil
			}
			h, err := b.Run(run)
			absent(t, b.staging(), dir+".old")
			if tc.want == nil {
				if err != nil || h != uint64(at) {
					t.Fatalf("%d %v", h, err)
				}
				absent(t, b.marker())
				c.same(t, opened(t, dir))
				if !before {
					t.Fatal("the swap ran without its step before it")
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("%d %v, want %v", h, err, tc.want)
			}
			if l := opened(t, dir); l.Height() != old {
				t.Fatalf("the ledger below the trusted block is at %d after a failed attempt, want %d", l.Height(), old)
			}
			if tc.ctx != nil {
				return
			}
			if !tc.marker {
				if raw, err := os.ReadFile(b.marker()); err != nil || !strings.HasSuffix(string(raw), ":1:false\n") || b.Fails() != 1 {
					t.Fatalf("the record after a failed attempt: %q %v", raw, err)
				}
				return
			}
			if h, err := b.Run(ctx); err != nil || h != uint64(at) {
				t.Fatalf("the start after a skipped attempt: %d %v", h, err)
			}
			absent(t, b.marker())
			c.same(t, opened(t, dir))
		})
	}
}

func TestReplace(t *testing.T) {
	put := func(t *testing.T, dir, id string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "id"), []byte(id), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		old     bool
		staged  bool
		locked  bool
		want    string
		failed  bool
		leftNew bool
	}{
		{"swapped", true, true, false, "new", false, false},
		{"no staged ledger", true, false, false, "old", true, false},
		{"no old ledger", false, true, false, "", true, true},
		{"the staged ledger cannot move", true, true, true, "old", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "ledger")
			staged := dir + ".new"
			if tc.locked {
				staged = filepath.Join(base, "locked", "ledger.new")
			}
			if tc.old {
				put(t, dir, "old")
				put(t, dir+".old", "stale")
			}
			if tc.staged {
				put(t, staged, "new")
			}
			if tc.locked {
				if err := os.Chmod(filepath.Dir(staged), 0o500); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Chmod(filepath.Dir(staged), 0o700) })
			}
			err := ledger.Replace(staged, dir)
			if (err != nil) != tc.failed || errors.Is(err, ledger.ErrSwap) {
				t.Fatalf("replace: %v", err)
			}
			absent(t, dir+".old")
			if got, _ := os.ReadFile(filepath.Join(dir, "id")); string(got) != tc.want {
				t.Fatalf("the ledger is %q, want %q", got, tc.want)
			}
			if _, err := os.Lstat(staged); (err == nil) != tc.leftNew {
				t.Fatalf("the staged ledger: %v", err)
			}
		})
	}
}

func TestSettle(t *testing.T) {
	put := func(t *testing.T, dir, id string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "id"), []byte(id), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name     string
		ledger   string
		old      string
		staged   bool
		marker   bool
		want     string
		restored bool
		stranded bool
	}{
		{"nothing", "", "", false, false, "", false, false},
		{"killed in the download", "old", "", false, false, "old", false, false},
		{"killed in the check", "old", "", true, true, "old", false, false},
		{"killed after the old ledger was moved aside", "", "old", true, true, "old", true, false},
		{"killed before the old ledger was removed", "new", "old", false, true, "new", false, false},
		{"an old ledger left aside", "", "old", false, false, "old", true, false},
		{"a first start killed in the check", "", "", true, true, "", false, false},
		{"an older release killed after it moved its ledger aside", "", "old", false, false, "", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "ledger")
			if tc.ledger != "" {
				put(t, dir, tc.ledger)
			}
			if tc.old != "" {
				put(t, dir+".old", tc.old)
			}
			if tc.staged {
				put(t, dir+".new", "new")
			}
			if tc.marker {
				if err := os.WriteFile(dir+".tried", nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.stranded {
				if err := os.WriteFile(dir+".stranded", nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			restored, err := Settle(dir)
			absent(t, dir+".stranded")
			if err != nil || restored != tc.restored {
				t.Fatalf("settle: %v %v", restored, err)
			}
			absent(t, dir+".old")
			if got, _ := os.ReadFile(filepath.Join(dir, "id")); string(got) != tc.want {
				t.Fatalf("the ledger is %q, want %q", got, tc.want)
			}
			if tc.want != "" {
				absent(t, dir+".new")
			}
			if _, err := os.Lstat(dir + ".tried"); (err == nil) != tc.marker {
				t.Fatalf("the record of the attempt: %v", err)
			}
		})
	}
}

func TestBootBesideAfterTheSwapKeepsItsRecord(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	b, dir := c.boot(t, c.trust(c.top), src)
	b.Beside = true
	src.marker = b.marker()
	c.below(t, dir, 3)
	b.Before = func() error {
		os.Remove(b.marker())
		return os.MkdirAll(filepath.Join(b.marker(), "x"), 0o700)
	}
	if h, err := b.Run(ctx); err != nil || h != uint64(at) {
		t.Fatalf("a swap whose record of the attempt stays: %d %v", h, err)
	}
	c.same(t, opened(t, dir))
}

func TestBootBesideRounds(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	for _, tc := range []struct {
		name   string
		answer int
		rounds int
		want   error
	}{
		{"busy for every round", 0, 4, ErrBusy},
		{"an answer in the third round", 3, 3, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20, err: errors.New("busy")}
			b, dir := c.boot(t, c.trust(c.top), src)
			b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 4, time.Second, time.Millisecond, 2*time.Millisecond
			src.marker = b.marker()
			c.below(t, dir, 3)
			rounds := 1
			b.Failed = func(int, error) {
				rounds++
				if rounds == tc.answer {
					src.err = nil
				}
			}
			bounded, stop := context.WithTimeout(ctx, 20*time.Second)
			defer stop()
			h, err := b.Run(bounded)
			if rounds != tc.rounds || !errors.Is(err, tc.want) || tc.want == nil && err != nil {
				t.Fatalf("%d rounds, %d %v", rounds, h, err)
			}
			if tc.want == nil {
				c.same(t, opened(t, dir))
			} else if l := opened(t, dir); l.Height() != 3 {
				t.Fatalf("the ledger is at %d after the rounds", l.Height())
			}
		})
	}
}

func TestBootBesideRefusesATrustedBlockOnce(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	foreign := root
	foreign.Hash[0] ^= 1
	for _, tc := range []struct {
		name string
		root Trust
		now  func() time.Time
		want error
	}{
		{"another block at the trusted height", foreign, nil, ErrRoot},
		{"a trusted block older than the trusting period", root, func() time.Time { return c.now().Add(trust) }, ErrExpired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
			b, dir := c.boot(t, tc.root, src)
			b.Beside = true
			src.marker = b.marker()
			c.below(t, dir, 3)
			if tc.now != nil {
				b.Now = tc.now
			}
			if _, err := b.Run(ctx); !errors.Is(err, tc.want) || src.pieces == 0 {
				t.Fatalf("the first attempt: %v after %d pieces", err, src.pieces)
			}
			asked := src.pieces
			if _, err := b.Run(ctx); !errors.Is(err, ErrRefused) || src.pieces != asked || b.Fails() != 1 {
				t.Fatalf("the next attempt for the same trusted block: %v after %d more pieces, %d failed attempts", err, src.pieces-asked, b.Fails())
			}
			b.Now = c.now
			if tc.now != nil {
				if h, err := b.Run(ctx); err != nil || h != uint64(at) {
					t.Fatalf("the same trusted block with the clock set back behind the refusal: %d %v", h, err)
				}
				absent(t, b.refusal())
				if l := opened(t, dir); int64(l.Height()) != c.top {
					t.Fatalf("the ledger is at %d", l.Height())
				}
				return
			}
			if _, err := b.Run(ctx); !errors.Is(err, ErrRefused) {
				t.Fatalf("the same trusted block within the refusal's term: %v", err)
			}
			b.Root = c.trust(c.top - 1)
			if h, err := b.Run(ctx); err != nil || h != uint64(at) {
				t.Fatalf("an attempt for another trusted block: %d %v", h, err)
			}
			absent(t, b.refusal())
			if l := opened(t, dir); int64(l.Height()) != c.top-1 {
				t.Fatalf("the ledger is at %d", l.Height())
			}
		})
	}
}

func TestBootSilence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		silent bool
		unfit  bool
	}{
		{"connection refused", &url.Error{Op: "Post", Err: &net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}}, true, false},
		{"reset", &url.Error{Op: "Post", Err: &net.OpError{Op: "read", Err: syscall.ECONNRESET}}, true, false},
		{"unreachable", &url.Error{Op: "Post", Err: syscall.EHOSTUNREACH}, true, false},
		{"network unreachable", &url.Error{Op: "Post", Err: syscall.ENETUNREACH}, true, false},
		{"no such host", &url.Error{Op: "Post", Err: &net.DNSError{Err: "no such host", Name: "anchor"}}, true, false},
		{"a timeout", &url.Error{Op: "Post", Err: context.DeadlineExceeded}, true, false},
		{"a deadline", context.DeadlineExceeded, true, false},
		{"a refused certificate", &url.Error{Op: "Post", Err: &tls.CertificateVerificationError{Err: errors.New("unknown authority")}}, true, false},
		{"a TLS alert", &url.Error{Op: "Post", Err: &net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}}, true, false},
		{"another transport error", &url.Error{Op: "Post", Err: errors.New("malformed HTTP response")}, true, false},
		{"a connection closed by the anchor's limiter", &url.Error{Op: "Post", Err: io.EOF}, true, false},
		{"a busy anchor", errors.New("anchor: 429"), false, false},
	} {
		if got := silent(tc.err); got != tc.silent {
			t.Errorf("%s: silent %v", tc.name, got)
		}
		if got := kind(tc.err, false) > replyQuiet; got != tc.unfit {
			t.Errorf("%s: unusable %v", tc.name, got)
		}
	}
}

func TestBootKeepsAskingAnAnchorThatClosesItsConnections(t *testing.T) {
	c := busyChain(t)
	c.quiet(2)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	src, err := NewHTTPBlocks("https://"+l.Addr().String(), &http.Client{Timeout: time.Second}, time.Second, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	b, dir := c.boot(t, c.trust(c.top), src)
	b.Round, b.Pause, b.Longest = 100*time.Millisecond, 10*time.Millisecond, 20*time.Millisecond
	rounds := 1
	b.Failed = func(int, error) { rounds++ }
	bounded, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if _, err := b.Run(bounded); bounded.Err() == nil || rounds < 2 {
		t.Fatalf("a first start gave up after %d rounds on an anchor that closes its connections: %v", rounds, err)
	}
	absent(t, dir)
}

func TestBootBesideAnotherBlockFromOneSource(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	foreign := c.trust(c.top)
	foreign.Hash[0] ^= 1
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	down := &snapSource{source: &source{c: c, err: errDown}, err: errDown}
	b, dir := c.boot(t, foreign, src, down)
	b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 4, time.Second, time.Millisecond, 2*time.Millisecond
	src.marker = b.marker()
	c.below(t, dir, 3)
	rounds := 1
	b.Failed = func(int, error) { rounds++ }
	if _, err := b.Run(ctx); err == nil || errors.Is(err, ErrRoot) || errors.Is(err, ErrSettled) || !errors.Is(err, ErrBusy) || rounds != 4 || src.pieces != 1 {
		t.Fatalf("another block at the trusted height from one source of two: %d rounds, %d pieces, %v", rounds, src.pieces, err)
	}
	absent(t, b.refusal())
	if l := opened(t, dir); l.Height() != 3 {
		t.Fatalf("the ledger is at %d", l.Height())
	}
}

func TestBootFirstStartRecordsNoRefusal(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	foreign := c.trust(c.top)
	foreign.Hash[0] ^= 1
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	b, _ := c.boot(t, foreign, src)
	src.marker = b.marker()
	if _, err := b.Run(ctx); !errors.Is(err, ErrRoot) {
		t.Fatalf("a first start given another block at the trusted height: %v", err)
	}
	absent(t, b.refusal())
}

func TestBesideRoundVerdict(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	foreign := root
	foreign.Hash[0] ^= 1
	none := func() *snapSource { return &snapSource{source: &source{c: c}} }
	good := func() *snapSource {
		return &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	}
	failing := func(err error) *snapSource {
		return &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20, err: err}
	}
	down := func() *snapSource { return failing(errDown) }
	dead := func() *snapSource { return &snapSource{source: &source{c: c, err: errDown}, err: errDown} }
	busy := func() *snapSource { return failing(errors.New("snapstart: snapshot: 429 Too Many Requests")) }
	unchecked := func() *snapSource {
		return &snapSource{source: &source{c: c}, file: honest, height: uint64(at - 1), piece: 1 << 20}
	}
	for _, tc := range []struct {
		name      string
		sources   []*snapSource
		root      Trust
		max       uint64
		now       func() time.Time
		refuse    bool
		final     bool
		retry     bool
		downloads int
	}{
		{"every anchor without a snapshot", []*snapSource{none(), none()}, root, 0, nil, false, false, false, 0},
		{"one without a snapshot, one silent", []*snapSource{none(), down()}, root, 0, nil, false, false, true, 0},
		{"one without a snapshot, one busy", []*snapSource{none(), busy()}, root, 0, nil, false, false, true, 0},
		{"every snapshot too large", []*snapSource{good(), good()}, root, uint64(len(honest) - 1), nil, false, false, false, 0},
		{"one too large, one silent", []*snapSource{good(), down()}, root, uint64(len(honest) - 1), nil, false, false, true, 0},
		{"every anchor silent", []*snapSource{down(), down()}, root, 0, nil, false, false, true, 0},
		{"a snapshot that does not check", []*snapSource{unchecked()}, root, 0, nil, false, false, false, 1},
		{"another block at the trusted height from every anchor", []*snapSource{good()}, foreign, 0, nil, false, false, false, 1},
		{"another block at the trusted height from one anchor, one silent", []*snapSource{good(), dead()}, foreign, 0, nil, false, false, true, 1},
		{"a snapshot that does not check from every anchor", []*snapSource{unchecked(), unchecked()}, root, 0, nil, false, false, false, 2},
		{"a trusted block older than the trusting period", []*snapSource{good()}, root, 0, func() time.Time { return c.now().Add(trust) }, false, false, false, 1},
		{"blocks ahead of the clock", []*snapSource{good(), good()}, root, 0, func() time.Time { return c.now().Add(-time.Hour) }, false, false, false, 1},
		{"a ledger that cannot be put in place here", []*snapSource{good(), good()}, root, 0, nil, true, false, false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sources := make([]SnapshotSource, len(tc.sources))
			for i, s := range tc.sources {
				sources[i] = s
			}
			b, dir := c.boot(t, tc.root, sources...)
			b.Beside, b.Rounds, b.Round, b.Pause, b.Longest = true, 3, time.Second, time.Millisecond, 2*time.Millisecond
			for _, s := range tc.sources {
				s.marker = b.marker()
			}
			c.below(t, dir, 3)
			if tc.max > 0 {
				b.Max = tc.max
			}
			if tc.now != nil {
				b.Now = tc.now
			}
			if tc.refuse {
				b.Before = func() error { return errors.New("the head stays") }
			}
			rounds := 1
			b.Failed = func(int, error) { rounds++ }
			_, err := b.Run(ctx)
			downloads := 0
			for _, s := range tc.sources {
				if s.file != nil && s.err == nil && s.pieces > 0 && tc.max == 0 {
					downloads++
				}
			}
			if final := errors.Is(err, ErrSettled); err == nil || final != tc.final || (rounds > 1) != tc.retry || downloads != tc.downloads || b.Fails() != 1 {
				t.Fatalf("final %v, %d rounds, %d downloads, %d failed attempts: %v", errors.Is(err, ErrSettled), rounds, downloads, b.Fails(), err)
			}
			if raw, err := os.ReadFile(b.marker()); err != nil || !strings.HasSuffix(string(raw), ":1:false\n") {
				t.Fatalf("the record after a failed attempt: %q %v", raw, err)
			}
			recorded := errors.Is(err, ErrRoot) || errors.Is(err, ErrExpired)
			if _, serr := os.Stat(b.refusal()); (serr == nil) != recorded {
				t.Fatalf("a refusal recorded %v after %v", serr == nil, err)
			}
			if l := opened(t, dir); l.Height() != 3 {
				t.Fatalf("the ledger is at %d", l.Height())
			}
		})
	}
}

func TestBesideAfterCrashes(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	root := c.trust(c.top)
	for _, tc := range []struct {
		name     string
		record   Trust
		fails    int
		building bool
		want     error
		after    int
	}{
		{"one crash", root, 0, true, ErrTried, 1},
		{"a crash after failed attempts", root, 1, true, ErrTried, 2},
		{"a crash after many failed attempts", root, 40, true, ErrTried, 41},
		{"failed attempts and a skipped start", root, 1, false, nil, 0},
		{"a crash for another trusted block", c.trust(c.top - 1), 0, true, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
			b, dir := c.boot(t, tc.record, src)
			b.Beside = true
			src.marker = b.marker()
			c.below(t, dir, 3)
			if err := b.mark(tc.fails, tc.building); err != nil {
				t.Fatal(err)
			}
			b.Root = root
			_, err := b.Run(ctx)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("%v", err)
				}
				absent(t, b.marker())
				c.same(t, opened(t, dir))
				return
			}
			if !errors.Is(err, tc.want) || errors.Is(err, ErrSettled) || src.pieces != 0 || b.Fails() != tc.after {
				t.Fatalf("%d failed attempts, %v after %d pieces", b.Fails(), err, src.pieces)
			}
			if raw, err := os.ReadFile(b.marker()); err != nil || !strings.HasSuffix(string(raw), ":"+strconv.Itoa(tc.after)+":false\n") {
				t.Fatalf("the record after a crash: %q %v", raw, err)
			}
			if _, err := b.Run(ctx); err != nil {
				t.Fatalf("the start after the skipped one: %v", err)
			}
			c.same(t, opened(t, dir))
		})
	}
}

func TestBesideStopsAtUnknownRules(t *testing.T) {
	c := newTestChain(t, 4)
	c.ref.Implements(fold.Rules + 1)
	c.next(c.grant())
	c.toRules(fold.Rules)
	T := int64(c.ref.Time()) + 3*gap
	up := op.Op{Kind: op.KindUpgrade}
	up.Body.Upgrade = op.Upgrade{Version: fold.Rules + 1, At: uint64(T)}
	c.next(c.rootOp(&up))
	c.nextAt(T)
	c.next(c.grant())
	at := c.top
	c.quiet(2)
	src := &snapSource{source: &source{c: c}, file: c.snapshotAt(at, 0), height: uint64(at), piece: 512}
	b, dir := c.boot(t, c.trust(c.top), src)
	b.Beside = true
	src.marker = b.marker()
	c.below(t, dir, 1)
	if _, err := b.Run(ctx); !errors.Is(err, ErrUpgrade) || !errors.Is(err, ErrSettled) {
		t.Fatalf("a snapshot under unknown rules beside a ledger: %v", err)
	}
}

func TestBootFirstStartIgnoresARefusal(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	b, dir := c.boot(t, c.trust(c.top), src)
	src.marker = b.marker()
	if err := os.WriteFile(b.refusal(), trustRecord(b.Root), 0o600); err != nil {
		t.Fatal(err)
	}
	if h, err := b.Run(ctx); err != nil || h != uint64(at) {
		t.Fatalf("a first start with a record of a refusal: %d %v", h, err)
	}
	absent(t, b.refusal())
	c.same(t, opened(t, dir))
}

func TestBootFirstStartAnotherBlockFromOneSource(t *testing.T) {
	c := busyChain(t)
	at := c.top - 4
	honest := c.snapshotAt(at, 0)
	c.quiet(2)
	foreign := c.trust(c.top)
	foreign.Hash[0] ^= 1
	src := &snapSource{source: &source{c: c}, file: honest, height: uint64(at), piece: 1 << 20}
	dead := &snapSource{source: &source{c: c, err: errDown}, err: errDown}
	b, _ := c.boot(t, foreign, src, dead)
	b.Round, b.Pause, b.Longest = 100*time.Millisecond, time.Millisecond, 2*time.Millisecond
	src.marker = b.marker()
	rounds := 1
	b.Failed = func(int, error) { rounds++ }
	bounded, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	start := time.Now()
	if _, err := b.Run(bounded); err == nil || bounded.Err() != nil || rounds < 2 || time.Since(start) < b.hold() || src.pieces != 1 {
		t.Fatalf("a first start given another block at the trusted height by one source of two: %d rounds, %d pieces, %v", rounds, src.pieces, err)
	}
}
