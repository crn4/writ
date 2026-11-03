package follow

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"time"

	"github.com/cometbft/cometbft/light/provider"
	"github.com/cometbft/cometbft/types"
)

type tip interface {
	Head(ctx context.Context) (int64, error)
}

type anchorState struct {
	head    atomic.Int64
	until   atomic.Int64
	span    atomic.Int64
	seen    atomic.Int64
	revived atomic.Int64
}

type pool struct {
	wait    time.Duration
	slow    time.Duration
	timeout time.Duration
	bench   time.Duration
	max     time.Duration
	start   time.Time
	st      []anchorState
	round   int64
}

func newPool(cfg *LightConfig) *pool {
	return &pool{wait: cfg.WitnessWait, slow: cfg.Slow, timeout: cfg.WitnessTimeout, bench: cfg.Bench, max: cfg.BenchMax, start: time.Now(),
		st: make([]anchorState, len(cfg.RPC))}
}

func (p *pool) now() int64 { return int64(time.Since(p.start)) }

func (p *pool) out(i int) bool { return p.now() < p.st[i].until.Load() }

func (p *pool) benched(i int) bool {
	if !p.out(i) {
		return false
	}
	for j := range p.st {
		if j != i && !p.out(j) {
			return true
		}
	}
	return false
}

func (p *pool) fail(i int) {
	d := min(max(2*time.Duration(p.st[i].span.Load()), p.bench), p.max)
	p.st[i].span.Store(int64(d))
	p.st[i].until.Store(p.now() + int64(d))
}

func (p *pool) missed(i int, round int64) {
	if !p.out(i) && p.st[i].seen.Load() <= round {
		p.fail(i)
	}
}

func (p *pool) ok(i int) {
	p.st[i].span.Store(0)
	p.st[i].until.Store(0)
	p.st[i].revived.Store(0)
}

func (p *pool) revive(t int64) {
	now := p.now()
	for i := range p.st {
		if s := &p.st[i]; p.out(i) && s.seen.Load() == p.round && s.head.Load() >= t && (s.revived.Load() == 0 || now-s.revived.Load() >= s.span.Load()) {
			s.until.Store(0)
			s.revived.Store(max(now, 1))
		}
	}
}

func (p *pool) heads(ctx context.Context, rpcs []tip) []int64 {
	type answer struct {
		i int
		h int64
	}
	ch := make(chan answer, len(rpcs))
	asked := 0
	p.round++
	round := p.round
	for i, r := range rpcs {
		asked++
		go func() {
			c, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.timeout)
			defer cancel()
			h, err := r.Head(c)
			if err != nil || h < 1 {
				p.missed(i, round)
				ch <- answer{i, 0}
				return
			}
			p.st[i].head.Store(h)
			p.st[i].seen.Store(round)
			ch <- answer{i, h}
		}()
	}
	need := len(rpcs) - (len(rpcs)-1)/3
	var got []int64
	timer := time.NewTimer(p.timeout)
	defer timer.Stop()
	for range asked {
		select {
		case a := <-ch:
			if a.h > 0 {
				got = append(got, a.h)
			}
		case <-timer.C:
			return got
		case <-ctx.Done():
			return got
		}
		if len(got) >= need {
			return got
		}
	}
	return got
}

func target(heads []int64, n int) int64 {
	if len(heads) == 0 {
		return 0
	}
	slices.Sort(heads)
	slices.Reverse(heads)
	return heads[min((n-1)/3, len(heads)-1)]
}

type guarded struct {
	p    provider.Provider
	i    int
	pool *pool
}

func (g *guarded) ChainID() string { return g.p.ChainID() }

func (g *guarded) String() string { return "anchor" }

func (g *guarded) ReportEvidence(ctx context.Context, ev types.Evidence) error {
	return g.p.ReportEvidence(ctx, ev)
}

func (g *guarded) LightBlock(ctx context.Context, height int64) (*types.LightBlock, error) {
	if g.pool.benched(g.i) {
		return nil, provider.ErrNoResponse
	}
	if head := g.pool.st[g.i].head.Load(); height > 0 && head > 0 && height > head+1 {
		return nil, provider.ErrNoResponse
	}
	deadline := time.Now().Add(g.pool.wait)
	for {
		start := time.Now()
		c, cancel := context.WithTimeout(ctx, g.pool.timeout)
		lb, err := g.p.LightBlock(c, height)
		cancel()
		var bad provider.ErrBadLightBlock
		switch {
		case err == nil && time.Since(start) > g.pool.slow:
			g.pool.fail(g.i)
			return unprioritized(lb), nil
		case err == nil:
			g.pool.ok(g.i)
			return unprioritized(lb), nil
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case errors.Is(err, provider.ErrHeightTooHigh) && time.Now().Before(deadline):
			select {
			case <-time.After(min(g.pool.wait/5, time.Until(deadline))):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		case errors.Is(err, provider.ErrLightBlockNotFound):
			return nil, err
		case errors.As(err, &bad):
			g.pool.fail(g.i)
			return nil, err
		default:
			g.pool.fail(g.i)
			return nil, provider.ErrNoResponse
		}
	}
}

func unprioritized(lb *types.LightBlock) *types.LightBlock {
	if lb == nil || lb.ValidatorSet == nil {
		return lb
	}
	for _, v := range lb.ValidatorSet.Validators {
		v.ProposerPriority = 0
	}
	if p := lb.ValidatorSet.Proposer; p != nil {
		p.ProposerPriority = 0
	}
	return lb
}
