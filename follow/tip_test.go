package follow

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type tip struct {
	h     atomic.Int64
	err   error
	delay time.Duration
	calls atomic.Int64
}

func (t *tip) Head(ctx context.Context) (int64, error) {
	t.calls.Add(1)
	if t.delay > 0 {
		select {
		case <-time.After(t.delay):
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	return t.h.Load(), t.err
}

func tipAt(h int64) *tip {
	t := &tip{}
	t.h.Store(h)
	return t
}

func tips(ts ...*tip) []Tip {
	out := make([]Tip, len(ts))
	for i, t := range ts {
		out[i] = t
	}
	return out
}

func TestTarget(t *testing.T) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	down := &tip{err: errors.New("down")}
	slow := &tip{delay: time.Hour}
	slow.h.Store(500)
	for _, tc := range []struct {
		name string
		tips []Tip
		want int64
		err  error
	}{
		{"one anchor", tips(tipAt(7)), 7, nil},
		{"one anchor down", tips(down), 0, ErrNoHeads},
		{"one anchor at height 0", tips(tipAt(0)), 0, ErrNoHeads},
		{"one anchor past 2^62", tips(tipAt(1<<62 + 1)), 0, ErrNoHeads},
		{"four: one lying high", tips(tipAt(10), tipAt(10), tipAt(10), tipAt(1<<40)), 10, nil},
		{"four: one lying low", tips(tipAt(10), tipAt(10), tipAt(10), tipAt(1)), 10, nil},
		{"four: one down", tips(tipAt(10), tipAt(12), down, tipAt(11)), 11, nil},
		{"four: one slow", tips(tipAt(10), tipAt(12), slow, tipAt(11)), 11, nil},
		{"four: two down", tips(tipAt(10), down, down, tipAt(11)), 10, nil},
		{"seven: two lying high", tips(tipAt(10), tipAt(1<<40), tipAt(10), tipAt(10), tipAt(1<<40), tipAt(10), tipAt(10)), 10, nil},
		{"seven: two lying low, two down", tips(tipAt(10), tipAt(1), down, tipAt(10), tipAt(1), down, tipAt(10)), 10, nil},
		{"none", nil, 0, ErrConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			got, err := Target(ctx, tc.tips, 200*time.Millisecond)
			if got != tc.want || !errors.Is(err, tc.err) || (tc.err == nil) != (err == nil) {
				t.Fatalf("%d %v, want %d %v", got, err, tc.want, tc.err)
			}
			if d := time.Since(start); d > 150*time.Millisecond && tc.name != "four: two down" {
				t.Fatalf("waited %v with enough answers", d)
			}
		})
	}
	if _, err := Target(ctx, tips(tipAt(1)), 0); !errors.Is(err, ErrConfig) {
		t.Fatalf("no timeout: %v", err)
	}
	start := time.Now()
	if got, err := Target(ctx, tips(slow, slow, slow, tipAt(9)), 50*time.Millisecond); got != 9 || err != nil || time.Since(start) > time.Second {
		t.Fatalf("three slow anchors: %d %v after %v", got, err, time.Since(start))
	}
}

func TestDecodeStatus(t *testing.T) {
	for _, tc := range []struct {
		body string
		want int64
	}{
		{`{"jsonrpc":"2.0","id":-1,"result":{"node_info":{},"sync_info":{"latest_block_hash":"AB","latest_block_height":"1234","catching_up":false}}}`, 1234},
		{`{"result":{"sync_info":{"latest_block_height":"1"}}}`, 1},
		{`{"result":{"sync_info":{"latest_block_height":"4611686018427387904"}}}`, 1 << 62},
		{`{"result":{"sync_info":{"latest_block_height":"4611686018427387905"}}}`, 0},
		{`{"result":{"sync_info":{"latest_block_height":"0"}}}`, 0},
		{`{"result":{"sync_info":{"latest_block_height":"-5"}}}`, 0},
		{`{"result":{"sync_info":{"latest_block_height":12}}}`, 0},
		{`{"result":{"sync_info":{"latest_block_height":"12a"}}}`, 0},
		{`{"result":{"sync_info":{}}}`, 0},
		{`{"error":{"code":-32603}}`, 0},
		{`{"result":`, 0},
		{``, 0},
	} {
		got, err := DecodeStatus([]byte(tc.body))
		if got != tc.want || (tc.want == 0) != errors.Is(err, ErrAnswer) {
			t.Errorf("%s: %d %v, want %d", tc.body, got, err, tc.want)
		}
	}
}

func FuzzDecodeStatus(f *testing.F) {
	f.Add([]byte(`{"result":{"sync_info":{"latest_block_height":"77"}}}`))
	f.Add([]byte(`{"result":{"sync_info":{"latest_block_height":"0"}}}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		h, err := DecodeStatus(b)
		if (err == nil) != (h >= 1 && h <= 1<<62) {
			t.Fatalf("height %d with %v", h, err)
		}
	})
}

func TestHTTPTip(t *testing.T) {
	var status int
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	good := `{"result":{"sync_info":{"latest_block_height":"42"}}}`
	ht, err := NewHTTPTip(srv.URL, srv.Client(), int64(len(good)))
	if err != nil {
		t.Fatal(err)
	}
	status, body = http.StatusOK, good
	if h, err := ht.Head(ctx); h != 42 || err != nil {
		t.Fatalf("the head: %d %v", h, err)
	}
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"an error", http.StatusInternalServerError, good},
		{"not served", http.StatusNotFound, ""},
		{"too long", http.StatusOK, good + " "},
		{"garbage", http.StatusOK, strings.Repeat("x", 10)},
	} {
		status, body = tc.status, tc.body
		if h, err := ht.Head(ctx); err == nil || h != 0 {
			t.Errorf("%s: %d %v", tc.name, h, err)
		}
	}
	if _, err := NewHTTPTip(srv.URL, nil, 1); !errors.Is(err, ErrConfig) {
		t.Fatal("no client")
	}
	if _, err := NewHTTPTip(srv.URL, srv.Client(), 0); !errors.Is(err, ErrConfig) {
		t.Fatal("no limit")
	}
}

func TestUntil(t *testing.T) {
	c := busyChain(t)
	l := c.rooted(t)
	p := c.climber(t, l, &source{c: c, max: 2})
	top, err := until(p, tips(tipAt(c.top)), c.top, time.Second, time.Millisecond, time.Second)
	if err != nil || top != c.trust(c.top) {
		t.Fatalf("to the head over pages: %v %v", top, err)
	}
	c.same(t, l)

	h := tipAt(c.top)
	start := time.Now()
	if _, err := until(p, tips(h), c.top+1, 50*time.Millisecond, 5*time.Millisecond, time.Second); !errors.Is(err, ErrBlock) || h.calls.Load() < 2 {
		t.Fatalf("a block that never comes: %v after %d asks", err, h.calls.Load())
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("waited %v", d)
	}
	if n := h.calls.Load(); n > 20 {
		t.Fatalf("%d asks in 50 ms with a poll of 5 ms", n)
	}

	if got, err := until(p, tips(tipAt(c.top)), 0, time.Second, time.Millisecond, time.Second); err != nil || got != c.trust(c.top) {
		t.Fatalf("the head already reached: %v %v", got, err)
	}

	l = c.rooted(t)
	p = c.climber(t, l, &source{c: c})
	if _, err := until(p, tips(tipAt(c.top+1000)), 0, 20*time.Millisecond, 5*time.Millisecond, time.Second); err == nil || Fatal(err) {
		t.Fatalf("a claimed head far above the chain: %v", err)
	}
	if l.Height() > uint64(c.top) {
		t.Fatalf("past the chain: %d", l.Height())
	}

	down := &tip{err: errors.New("no anchor answered")}
	p = c.climber(t, c.rooted(t), &source{c: c})
	if _, err := until(p, tips(down), 0, 50*time.Millisecond, 5*time.Millisecond, time.Second); !errors.Is(err, ErrNoHeads) || down.calls.Load() < 2 {
		t.Fatalf("unreachable heads: %v after %d asks", err, down.calls.Load())
	}

	l = c.rooted(t)
	withhold := &source{c: c, edit: func(p *cmtPage) {
		p.Blocks = p.Blocks[1:]
	}}
	p = c.climber(t, l, withhold)
	start = time.Now()
	if _, err := until(p, tips(tipAt(c.top)), 0, 10*time.Second, time.Millisecond, time.Second); !Fatal(err) || time.Since(start) > time.Second {
		t.Fatalf("a withholding source is not waited out: %v", err)
	}

	l = c.rooted(t)
	p = c.climber(t, l, &source{c: c, err: errors.New("down")})
	if _, err := until(p, tips(tipAt(c.top)), 0, 50*time.Millisecond, time.Millisecond, time.Second); err == nil || l.Height() != 1 {
		t.Fatalf("no blocks: %v at %d", err, l.Height())
	}

	l = c.rooted(t)
	p = c.climber(t, l, &source{c: c})
	if err := climb(t, p, c.top); err != nil {
		t.Fatal(err)
	}
	q := c.climber(t, l, &source{c: c})
	h = tipAt(c.top)
	if _, err := until(q, tips(h), 0, 30*time.Millisecond, 5*time.Millisecond, time.Second); !errors.Is(err, ErrBlock) {
		t.Fatalf("a ledger at the head without its hash: %v", err)
	}
	if !q.Resume(c.trust(c.top)) {
		t.Fatal("not resumed")
	}
	if got, err := until(q, tips(h), 0, 30*time.Millisecond, 5*time.Millisecond, time.Second); err != nil || got != c.trust(c.top) {
		t.Fatalf("a resumed head: %v %v", got, err)
	}
}

func until(p *Pinned, t []Tip, need int64, wait, poll, ask time.Duration) (Trust, error) {
	if err := p.SetSources(p.sources, t); err != nil {
		return Trust{}, err
	}
	return p.Until(ctx, need, wait, poll, ask)
}
