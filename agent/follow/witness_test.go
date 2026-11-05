package follow

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cometbft/cometbft/light/provider"
	"github.com/cometbft/cometbft/types"
)

func testPool(n int) *pool {
	return newPool(&LightConfig{WitnessWait: 100 * time.Millisecond, Slow: 150 * time.Millisecond, WitnessTimeout: 200 * time.Millisecond, Bench: time.Second, BenchMax: 4 * time.Second,
		RPC: make([]string, n)})
}

type fakeProvider struct {
	calls int
	fn    func(ctx context.Context, h int64) (*types.LightBlock, error)
}

func (f *fakeProvider) ChainID() string { return "c" }

func (f *fakeProvider) ReportEvidence(context.Context, types.Evidence) error { return nil }

func (f *fakeProvider) LightBlock(ctx context.Context, h int64) (*types.LightBlock, error) {
	f.calls++
	return f.fn(ctx, h)
}

type fakeTip func(ctx context.Context) (int64, error)

func (f fakeTip) Head(ctx context.Context) (int64, error) { return f(ctx) }

func TestTarget(t *testing.T) {
	for _, c := range []struct {
		name  string
		heads []int64
		n     int
		want  int64
	}{
		{"the second highest of four", []int64{10, 9, 9, 3}, 4, 9},
		{"a single inflated head", []int64{1000, 10, 10, 10}, 4, 10},
		{"a single low head", []int64{10, 10, 10, 2}, 4, 10},
		{"a block on two of four", []int64{11, 11, 10, 10}, 4, 11},
		{"a low and a missing head of four", []int64{10, 10, 2}, 4, 10},
		{"two inflated of seven", []int64{1000, 1000, 10, 10, 10, 10, 10}, 7, 10},
		{"three inflated of seven", []int64{1000, 1000, 1000, 10, 10, 10, 10}, 7, 1000},
		{"two anchors", []int64{10, 7}, 2, 10},
		{"three anchors", []int64{10, 9, 7}, 3, 10},
		{"a quorum of four answered", []int64{12, 11, 10}, 4, 11},
		{"fewer answers than the faulty bound", []int64{10}, 4, 10},
		{"no answers", nil, 4, 0},
	} {
		if got := target(c.heads, c.n); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestBench(t *testing.T) {
	p := testPool(3)
	if p.benched(0) {
		t.Fatal("benched before any failure")
	}
	p.fail(0)
	if !p.benched(0) {
		t.Fatal("not benched after a failure")
	}
	for range 5 {
		p.fail(0)
	}
	if d := time.Duration(p.st[0].span.Load()); d != 4*time.Second {
		t.Fatalf("bench grew to %v, want the 4s ceiling", d)
	}
	p.ok(0)
	if p.benched(0) || p.st[0].span.Load() != 0 {
		t.Fatal("an answer did not clear the bench")
	}
	p.fail(0)
	p.fail(0)
	if d := time.Duration(p.st[0].span.Load()); d != 2*time.Second {
		t.Fatalf("second failure benched for %v, want 2s", d)
	}
	p.fail(1)
	p.fail(2)
	for i := range 3 {
		if p.benched(i) {
			t.Fatalf("anchor %d benched while every anchor is out", i)
		}
	}
}

func TestGuarded(t *testing.T) {
	lb := &types.LightBlock{}
	for _, c := range []struct {
		name    string
		head    int64
		height  int64
		fn      func(ctx context.Context, h int64) (*types.LightBlock, error)
		want    error
		calls   int
		benched bool
		within  time.Duration
	}{
		{"answers", 0, 5, func(context.Context, int64) (*types.LightBlock, error) { return lb, nil }, nil, 1, false, 150 * time.Millisecond},
		{"catches up within the wait", 0, 5, func() func(context.Context, int64) (*types.LightBlock, error) {
			n := 0
			return func(context.Context, int64) (*types.LightBlock, error) {
				if n++; n < 3 {
					return nil, provider.ErrHeightTooHigh
				}
				return lb, nil
			}
		}(), nil, 3, false, 300 * time.Millisecond},
		{"stays behind", 0, 5, func(context.Context, int64) (*types.LightBlock, error) { return nil, provider.ErrHeightTooHigh }, provider.ErrNoResponse, -1, true, 450 * time.Millisecond},
		{"slow answer", 0, 5, func(context.Context, int64) (*types.LightBlock, error) {
			time.Sleep(160 * time.Millisecond)
			return lb, nil
		}, nil, 1, true, 500 * time.Millisecond},
		{"silent", 0, 5, func(ctx context.Context, _ int64) (*types.LightBlock, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(2 * time.Second):
				return nil, errors.New("gave up")
			}
		}, provider.ErrNoResponse, 1, true, 900 * time.Millisecond},
		{"refuses", 0, 5, func(context.Context, int64) (*types.LightBlock, error) { return nil, errors.New("connection refused") }, provider.ErrNoResponse, 1, true, 150 * time.Millisecond},
		{"bad block", 0, 5, func(context.Context, int64) (*types.LightBlock, error) {
			return nil, provider.ErrBadLightBlock{Reason: errors.New("x")}
		}, provider.ErrBadLightBlock{Reason: errors.New("x")}, 1, true, 150 * time.Millisecond},
		{"pruned", 0, 5, func(context.Context, int64) (*types.LightBlock, error) { return nil, provider.ErrLightBlockNotFound }, provider.ErrLightBlockNotFound, 1, false, 150 * time.Millisecond},
		{"head two blocks behind", 3, 5, func(context.Context, int64) (*types.LightBlock, error) { return lb, nil }, provider.ErrNoResponse, 0, false, 100 * time.Millisecond},
		{"head one block behind", 4, 5, func(context.Context, int64) (*types.LightBlock, error) { return lb, nil }, nil, 1, false, 150 * time.Millisecond},
		{"latest asked", 3, 0, func(context.Context, int64) (*types.LightBlock, error) { return lb, nil }, nil, 1, false, 150 * time.Millisecond},
	} {
		p := testPool(2)
		p.st[0].head.Store(c.head)
		f := &fakeProvider{fn: c.fn}
		g := &guarded{p: f, i: 0, pool: p}
		start := time.Now()
		_, err := g.LightBlock(context.Background(), c.height)
		took := time.Since(start)
		var bad provider.ErrBadLightBlock
		if errors.As(c.want, &bad) && !errors.As(err, &bad) || !errors.As(c.want, &bad) && err != c.want {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if c.calls >= 0 && f.calls != c.calls {
			t.Errorf("%s: %d calls, want %d", c.name, f.calls, c.calls)
		}
		if p.out(0) != c.benched {
			t.Errorf("%s: benched %v, want %v", c.name, p.out(0), c.benched)
		}
		if took > c.within {
			t.Errorf("%s: took %v, want within %v", c.name, took, c.within)
		}
	}
}

func TestGuardedSkipsWhileBenched(t *testing.T) {
	p := testPool(2)
	f := &fakeProvider{fn: func(context.Context, int64) (*types.LightBlock, error) { return nil, provider.ErrHeightTooHigh }}
	g := &guarded{p: f, i: 0, pool: p}
	g.LightBlock(context.Background(), 5)
	calls := f.calls
	if _, err := g.LightBlock(context.Background(), 5); err != provider.ErrNoResponse || f.calls != calls {
		t.Fatalf("a benched anchor was asked: %v, %d calls", err, f.calls-calls)
	}
	p.fail(1)
	if _, err := g.LightBlock(context.Background(), 5); f.calls == calls {
		t.Fatalf("an anchor was skipped while every anchor is out: %v", err)
	}
}

func TestGuardedCancelled(t *testing.T) {
	p := testPool(2)
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeProvider{fn: func(context.Context, int64) (*types.LightBlock, error) {
		cancel()
		return nil, provider.ErrHeightTooHigh
	}}
	g := &guarded{p: f, i: 0, pool: p}
	if _, err := g.LightBlock(ctx, 5); err != context.Canceled {
		t.Fatalf("cancelled call: %v", err)
	}
	if p.out(0) {
		t.Fatal("the caller's cancellation benched the anchor")
	}
}

func TestHeads(t *testing.T) {
	p := testPool(4)
	at := func(h int64) tip { return fakeTip(func(context.Context) (int64, error) { return h, nil }) }
	silent := fakeTip(func(ctx context.Context) (int64, error) { <-ctx.Done(); return 0, ctx.Err() })
	broken := fakeTip(func(context.Context) (int64, error) { return 0, errors.New("refused") })
	start := time.Now()
	got := p.heads(context.Background(), []tip{at(10), silent, at(11), at(12)})
	if took := time.Since(start); took > 150*time.Millisecond {
		t.Fatalf("waited %v for a silent anchor after a quorum answered", took)
	}
	if len(got) != 3 || target(got, 4) != 11 {
		t.Fatalf("heads %v", got)
	}
	if p.st[3].head.Load() != 12 {
		t.Fatal("a head was not recorded")
	}
	got = p.heads(context.Background(), []tip{at(10), broken, broken, silent})
	if len(got) != 1 || !p.out(1) || !p.out(2) {
		t.Fatalf("heads %v, failed anchors not benched", got)
	}
	q := testPool(4)
	late := fakeTip(func(ctx context.Context) (int64, error) {
		select {
		case <-time.After(50 * time.Millisecond):
			return 13, nil
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	})
	cctx, cancel := context.WithCancel(context.Background())
	q.heads(cctx, []tip{at(10), at(11), at(12), late})
	cancel()
	time.Sleep(250 * time.Millisecond)
	if q.out(3) || q.st[3].head.Load() != 13 {
		t.Fatal("an anchor answering after the quorum was set aside when the caller returned")
	}
	if !p.out(3) {
		t.Fatal("an anchor that never answered was not benched")
	}
}

func TestRevive(t *testing.T) {
	at := func(h int64, delay time.Duration, asked *atomic.Bool) tip {
		return fakeTip(func(context.Context) (int64, error) { asked.Store(true); time.Sleep(delay); return h, nil })
	}
	for _, c := range []struct {
		name     string
		bench    func(p *pool)
		head     int64
		previous bool
		out      bool
		span     time.Duration
	}{
		{"failed, answers at the target", func(p *pool) { p.fail(3) }, 12, false, false, time.Second},
		{"failed, answers below the target", func(p *pool) { p.fail(3) }, 9, false, true, time.Second},
		{"failed, answered only in an earlier round", func(p *pool) { p.fail(3) }, 12, true, true, time.Second},
		{"failed again within its time aside after a revival", func(p *pool) {
			p.fail(3)
			p.st[3].revived.Store(p.now())
			p.fail(3)
		}, 12, false, true, 2 * time.Second},
		{"failed again after its time aside since a revival", func(p *pool) {
			p.fail(3)
			p.st[3].revived.Store(p.now() - int64(3*time.Second))
			p.fail(3)
		}, 12, false, false, 2 * time.Second},
		{"a late miss of an earlier round after a revival", func(p *pool) {
			p.fail(3)
			p.round++
			p.st[3].seen.Store(p.round)
			p.st[3].revived.Store(p.now())
			p.st[3].until.Store(0)
			p.missed(3, p.round-1)
		}, 12, false, false, time.Second},
		{"misses while set aside do not lengthen the time aside", func(p *pool) {
			p.fail(3)
			for range 5 {
				p.missed(3, p.round)
			}
			if span := time.Duration(p.st[3].span.Load()); span != time.Second {
				t.Fatalf("span %v after misses while set aside", span)
			}
		}, 12, false, false, time.Second},
		{"a second outage after a block answered in time", func(p *pool) {
			p.fail(3)
			p.st[3].revived.Store(p.now())
			p.ok(3)
			p.fail(3)
			p.fail(3)
		}, 12, false, false, 2 * time.Second},
		{"not set aside", func(*pool) {}, 12, false, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := testPool(4)
			var asked [4]atomic.Bool
			tips := []tip{at(10, 50*time.Millisecond, &asked[0]), at(11, 0, &asked[1]), at(12, 0, &asked[2]), at(c.head, 0, &asked[3])}
			if c.previous {
				p.heads(context.Background(), tips)
				tips[3] = fakeTip(func(ctx context.Context) (int64, error) { asked[3].Store(true); <-ctx.Done(); return 0, ctx.Err() })
			}
			asked[3].Store(false)
			c.bench(p)
			got := p.heads(context.Background(), tips)
			p.revive(target(got, 4))
			if !asked[3].Load() || p.out(3) != c.out || time.Duration(p.st[3].span.Load()) < c.span {
				t.Fatalf("asked %v, out %v, span %v", asked[3].Load(), p.out(3), time.Duration(p.st[3].span.Load()))
			}
		})
	}
}

func TestUnprioritized(t *testing.T) {
	c := newTestChain(t, 4)
	vals := set(c.after[0])
	for i, v := range vals.Validators {
		v.ProposerPriority = int64(100 * (i + 1))
	}
	vals.Proposer.ProposerPriority = 7
	hash := vals.Hash()
	lb := unprioritized(&types.LightBlock{ValidatorSet: vals})
	for _, v := range append(lb.ValidatorSet.Validators, lb.ValidatorSet.Proposer) {
		if v.ProposerPriority != 0 {
			t.Fatalf("priority %d kept", v.ProposerPriority)
		}
	}
	if !bytes.Equal(lb.ValidatorSet.Hash(), hash) {
		t.Fatal("the set changed")
	}
	if unprioritized(&types.LightBlock{}).ValidatorSet != nil || unprioritized(nil) != nil {
		t.Fatal("a block without a set")
	}
}

func lightConfig(rpc int) LightConfig {
	cfg := LightConfig{ChainID: "c", TrustHeight: 1, TrustHash: make([]byte, 32), TrustPeriod: time.Hour, ClockDrift: time.Second, BlockLag: time.Second,
		Timeout: time.Second, MaxAnswer: 1 << 20, Stall: time.Minute, WitnessWait: 100 * time.Millisecond, Slow: 150 * time.Millisecond,
		WitnessTimeout: 200 * time.Millisecond, Bench: time.Second, BenchMax: 4 * time.Second, Dir: "light", TLS: &tls.Config{}}
	for i := range rpc {
		cfg.RPC = append(cfg.RPC, fmt.Sprintf("https://127.0.0.%d:26660", i+1))
	}
	return cfg
}

func TestLightConfigAnchors(t *testing.T) {
	for _, c := range []struct {
		rpc   int
		valid bool
	}{{0, false}, {1, true}, {2, true}, {4, true}} {
		cfg := lightConfig(c.rpc)
		if cfg.valid() != c.valid {
			t.Errorf("%d anchors: valid %v", c.rpc, !c.valid)
		}
		if c.valid {
			continue
		}
		if _, err := NewLight(cfg); !errors.Is(err, ErrConfig) {
			t.Errorf("%d anchors: %v", c.rpc, err)
		}
	}
}

func TestProviders(t *testing.T) {
	for _, c := range []struct {
		name      string
		rpc       int
		primary   int
		order     []int
		witnesses int
	}{
		{"one anchor witnesses itself", 1, 0, []int{0, 0}, 1},
		{"two anchors", 2, 1, []int{1, 0}, 1},
		{"four anchors", 4, 2, []int{2, 3, 0, 1}, 3},
	} {
		t.Run(c.name, func(t *testing.T) {
			cfg := lightConfig(c.rpc)
			l := &Light{cfg: cfg, pool: newPool(&cfg), primary: c.primary}
			for _, u := range cfg.RPC {
				r, err := NewRPC(u, cfg.Timeout, cfg.MaxAnswer, cfg.TLS, nil)
				if err != nil {
					t.Fatal(err)
				}
				l.rpcs = append(l.rpcs, r)
			}
			p, ws := l.providers()
			if len(ws) != c.witnesses {
				t.Fatalf("%d witnesses", len(ws))
			}
			got := []int{p.(*guarded).i}
			for _, w := range ws {
				if w == p {
					t.Fatal("the primary is its own witness object")
				}
				got = append(got, w.(*guarded).i)
			}
			if fmt.Sprint(got) != fmt.Sprint(c.order) {
				t.Fatalf("order %v", got)
			}
		})
	}
}
