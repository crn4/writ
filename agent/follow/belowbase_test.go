package follow

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBelowBase(t *testing.T) {
	for _, c := range []struct {
		name    string
		gone    []bool
		want    error
		climbed bool
	}{
		{"one source below its base, another serves", []bool{true, false}, nil, true},
		{"every source below its base", []bool{true, true, true}, ErrBelowBase, false},
		{"a single source below its base", []bool{true}, ErrBelowBase, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			ch := busyChain(t)
			all := make([]Through, len(c.gone))
			for i, g := range c.gone {
				s := &source{c: ch}
				if g {
					s.err = ErrBelowBase
				}
				all[i] = s
			}
			l := ch.rooted(t)
			p, err := NewPinned(l, ch.trust(1), all, ch.now, trust, drift)
			if err != nil {
				t.Fatal(err)
			}
			ok, err := p.Climb(ctx, ch.top)
			if c.want == nil && (err != nil || !ok) || c.want != nil && (!errors.Is(err, c.want) || Fatal(err)) {
				t.Fatalf("climb %v: %v", ok, err)
			}
			if c.climbed {
				ch.same(t, l)
			}
		})
	}
}

func TestBelowBaseIsNotSticky(t *testing.T) {
	ch := busyChain(t)
	s := &source{c: ch, err: ErrBelowBase}
	l := ch.rooted(t)
	p, err := NewPinned(l, ch.trust(1), []Through{s}, ch.now, trust, drift)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Climb(ctx, ch.top); !errors.Is(err, ErrBelowBase) {
		t.Fatalf("below the base: %v", err)
	}
	s.err = nil
	if ok, err := p.Climb(ctx, ch.top); !ok || err != nil {
		t.Fatalf("after an archive answers again: %v %v", ok, err)
	}
	ch.same(t, l)
}

func TestHTTPBlocksStatus(t *testing.T) {
	status := http.StatusGone
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	hb, err := NewHTTPBlocks(srv.URL, srv.Client(), time.Second, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		status int
		below  bool
	}{
		{http.StatusGone, true},
		{http.StatusServiceUnavailable, false},
		{http.StatusNotFound, false},
	} {
		status = c.status
		_, err := hb.Through(ctx, 1, 9)
		if err == nil || errors.Is(err, ErrBelowBase) != c.below {
			t.Errorf("status %d: %v", c.status, err)
		}
	}
}

func TestStranded(t *testing.T) {
	ch := busyChain(t)
	page, err := encodePage(&cmtPage{Last: ch.top, Blocks: []cmtDelivered{{Header: ch.headers[ch.top], Commit: ch.commits[ch.top], Txs: ch.txs[ch.top]}}})
	if err != nil {
		t.Fatal(err)
	}
	serve := func(status int) *HTTPBlocks {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			if status == http.StatusOK {
				w.Write(page)
			}
		}))
		t.Cleanup(srv.Close)
		hb, err := NewHTTPBlocks(srv.URL, srv.Client(), time.Second, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return hb
	}
	gone, busy, ok := serve(http.StatusGone), serve(http.StatusServiceUnavailable), serve(http.StatusOK)
	for _, c := range []struct {
		name    string
		sources []*HTTPBlocks
		want    bool
	}{
		{"every anchor below its base", []*HTTPBlocks{gone, gone}, true},
		{"the others unreachable", []*HTTPBlocks{busy, gone}, true},
		{"an archive still serves", []*HTTPBlocks{gone, ok}, false},
		{"none below its base", []*HTTPBlocks{busy, busy}, false},
		{"no anchors", nil, false},
	} {
		if got := Stranded(c.sources, uint64(ch.top-1)); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestBelowBaseOnlyWhenEveryAnchorSaysSo(t *testing.T) {
	ch := busyChain(t)
	for range 20 {
		down := &source{c: ch, err: errors.New("connection refused")}
		p, err := NewPinned(ch.rooted(t), ch.trust(1), []Through{&source{c: ch, err: ErrBelowBase}, down}, ch.now, trust, drift)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Climb(ctx, ch.top); err == nil || errors.Is(err, ErrBelowBase) {
			t.Fatalf("one anchor below its base, the other down: %v", err)
		}
	}
}
