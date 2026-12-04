package follow

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/anchor/anchortest"
)

var latestHeight = regexp.MustCompile(`"latest_block_height":"\d+"`)

func statusProxy(t *testing.T, target string, delay time.Duration, report func(string) string) string {
	t.Helper()
	upstream := "http" + strings.TrimPrefix(target, "tcp")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" || report == nil {
			http.Error(w, "no status", http.StatusInternalServerError)
			return
		}
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		res, err := http.Get(upstream + "/status")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		out, _ := io.ReadAll(res.Body)
		res.Body.Close()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, latestHeight.ReplaceAllStringFunc(string(out), report))
	}))
	t.Cleanup(s.Close)
	return s.URL
}

func reported(h int64) func(string) string {
	return func(string) string { return fmt.Sprintf(`"latest_block_height":"%d"`, h) }
}

func TestClimbsPastLyingHeads(t *testing.T) {
	if testing.Short() {
		t.Skip("runs CometBFT nodes")
	}
	c := anchortest.New(t, anchorBin, 4)
	c.WaitHeight(0, 4)
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: c.TLS()}}
	var sources []Through
	for i := range 4 {
		b, err := NewHTTPBlocks(c.URL(i), hc, 5*time.Second, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		sources = append(sources, b)
	}
	tipsOf := func(urls ...string) []Tip {
		var out []Tip
		for _, u := range urls {
			tp, err := NewHTTPTip(u, http.DefaultClient, 64<<10)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, tp)
		}
		return out
	}
	honest := func(s string) string { return s }
	run := func(name string, tips []Tip, d, limit time.Duration) {
		t.Helper()
		root := c.Height(0)
		p, err := NewPinned(netLedger(t, c, t.TempDir()), Trust{Height: root, Hash: hashAt(t, c, root)}, sources, time.Now, time.Hour, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		p.SetWitness(2 * time.Second)
		var worst time.Duration
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			start := time.Now()
			h, err := Target(ctx, tips, 2*time.Second)
			if err == nil {
				_, err = p.Climb(ctx, h)
			}
			worst = max(worst, time.Since(start))
			if Fatal(err) {
				t.Fatalf("%s: %v", name, err)
			}
		}
		lag := c.Height(2) - p.Last().Height
		t.Logf("%s: worst step %v, %d blocks behind at %d", name, worst, lag, p.Last().Height)
		if worst > limit || lag > 2 {
			t.Fatalf("%s: worst step %v, %d blocks behind", name, worst, lag)
		}
		if st, err := p.Standing(); st != Trusted {
			t.Fatalf("%s: standing %d %v", name, st, err)
		}
	}
	frozen := c.Height(0)
	run("one anchor holds its head, one is slow", tipsOf(statusProxy(t, c.RPC(0), 0, reported(frozen)), statusProxy(t, c.RPC(1), 3*time.Second, honest),
		statusProxy(t, c.RPC(2), 0, honest), statusProxy(t, c.RPC(3), 0, honest)), 20*time.Second, 2500*time.Millisecond)
	run("one anchor inflates its head", tipsOf(statusProxy(t, c.RPC(0), 0, reported(c.Height(0)+1000)), statusProxy(t, c.RPC(1), 0, honest),
		statusProxy(t, c.RPC(2), 0, honest), statusProxy(t, c.RPC(3), 0, honest)), 15*time.Second, 1500*time.Millisecond)
	blind := tipsOf(statusProxy(t, c.RPC(2), 0, nil), statusProxy(t, c.RPC(3), 0, nil))
	if _, err := Target(ctx, blind, time.Second); !errors.Is(err, ErrNoHeads) {
		t.Fatalf("no anchor told its head: %v", err)
	}
	direct := tipsOf(c.URL(0))
	direct[0].(*HTTPTip).client = hc
	if h, err := Target(ctx, direct, 2*time.Second); err != nil || h < frozen {
		t.Fatalf("the head from an anchor's service: %d %v", h, err)
	}
}
