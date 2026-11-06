package light

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	cmtmath "github.com/cometbft/cometbft/libs/math"
	cmtlight "github.com/cometbft/cometbft/light"
	"github.com/cometbft/cometbft/light/provider"
	lighthttp "github.com/cometbft/cometbft/light/provider/http"
	lightdb "github.com/cometbft/cometbft/light/store/db"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/fresh"
)

var (
	ErrBelow     = errors.New("light: the header is below the light client's first trusted height")
	ErrNoHeads   = errors.New("light: no anchor told its head")
	ErrNoTrusted = errors.New("light: no anchor gives the trusted header")
)

var (
	trustLevel = cmtmath.Fraction{Numerator: 2, Denominator: 3}
	forkLevel  = cmtmath.Fraction{Numerator: 1, Denominator: 3}
)

type Config struct {
	ChainID        string
	TrustHeight    int64
	TrustHash      []byte
	TrustPeriod    time.Duration
	ClockDrift     time.Duration
	BlockLag       time.Duration
	Timeout        time.Duration
	MaxAnswer      int64
	Stall          time.Duration
	WitnessWait    time.Duration
	Slow           time.Duration
	WitnessTimeout time.Duration
	Bench          time.Duration
	BenchMax       time.Duration
	Dir            string
	RPC            []string
	TLS            *tls.Config
	Dial           func(ctx context.Context, network, addr string) (net.Conn, error)
}

type Light struct {
	cfg     Config
	db      dbm.DB
	mu      sync.Mutex
	c       *cmtlight.Client
	rpcs    []*RPC
	tips    []tip
	pool    *pool
	primary int
	top     int64
	moved   time.Time
}

func (cfg *Config) valid() bool {
	return cfg.ChainID != "" && cfg.TrustHeight >= 1 && len(cfg.TrustHash) == 32 && cfg.TrustPeriod > 0 && cfg.ClockDrift > 0 && cfg.BlockLag > 0 &&
		cfg.Timeout > 0 && cfg.MaxAnswer > 0 && cfg.Stall > 0 && cfg.Dir != "" && len(cfg.RPC) >= 1 &&
		cfg.WitnessWait > 0 && cfg.WitnessWait < cfg.WitnessTimeout && cfg.Slow > 0 && cfg.Slow < cfg.WitnessTimeout && cfg.WitnessTimeout <= cfg.Timeout && cfg.Bench > 0 && cfg.Bench <= cfg.BenchMax
}

func New(cfg Config) (*Light, error) {
	l, err := open(cfg)
	return l, classify(err)
}

func Fatal(err error) bool { return follow.Fatal(classify(err)) }

func classify(err error) error {
	var expired cmtlight.ErrOldHeaderExpired
	switch {
	case errors.Is(err, cmtlight.ErrLightClientAttack):
		return fmt.Errorf("%w: %w", follow.ErrConflict, err)
	case errors.As(err, &expired):
		return fmt.Errorf("%w: %w", follow.ErrExpired, err)
	}
	return err
}

func open(cfg Config) (*Light, error) {
	if !cfg.valid() {
		return nil, follow.ErrConfig
	}
	db, err := dbm.NewGoLevelDB("light", cfg.Dir)
	if err != nil {
		return nil, err
	}
	l := &Light{cfg: cfg, db: db, pool: newPool(&cfg)}
	for _, addr := range cfg.RPC {
		r, err := NewRPC(addr, cfg.Timeout, cfg.MaxAnswer, cfg.TLS, cfg.Dial)
		if err != nil {
			db.Close()
			return nil, err
		}
		l.rpcs, l.tips = append(l.rpcs, r), append(l.tips, r)
	}
	trust := cmtlight.TrustOptions{Period: cfg.TrustPeriod, Height: cfg.TrustHeight, Hash: cfg.TrustHash}
	for range l.rpcs {
		ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
		primary, witnesses := l.providers()
		if l.c, err = cmtlight.NewClient(ctx, cfg.ChainID, trust, primary, witnesses, lightdb.New(db, cfg.ChainID), l.options()...); err == nil {
			cancel()
			return l, nil
		}
		set, aerr := l.setAside(ctx)
		cancel()
		if errors.Is(aerr, cmtlight.ErrLightClientAttack) {
			err = aerr
		}
		if aerr != nil || !set {
			break
		}
	}
	db.Close()
	return nil, err
}

func (l *Light) setAside(ctx context.Context) (bool, error) {
	blocks := make([]*types.LightBlock, len(l.rpcs))
	for i, r := range l.rpcs {
		if lb, err := lighthttp.NewWithClient(l.cfg.ChainID, r.c).LightBlock(ctx, l.cfg.TrustHeight); err == nil {
			blocks[i] = lb
		}
	}
	liars, err := conflicting(l.cfg.ChainID, l.cfg.TrustHash, blocks)
	if err != nil {
		return false, err
	}
	for _, i := range liars {
		l.pool.fail(i)
	}
	return len(liars) > 0, nil
}

func conflicting(chainID string, trustHash []byte, blocks []*types.LightBlock) ([]int, error) {
	var trusted *types.LightBlock
	for _, lb := range blocks {
		if lb != nil && bytes.Equal(lb.Hash(), trustHash) {
			trusted = lb
			break
		}
	}
	if trusted == nil {
		return nil, ErrNoTrusted
	}
	var liars []int
	for i, lb := range blocks {
		if lb == nil || bytes.Equal(lb.Hash(), trustHash) {
			continue
		}
		if lb.Height == trusted.Height && trusted.ValidatorSet.VerifyCommitLightTrusting(chainID, lb.Commit, forkLevel) == nil {
			return nil, fmt.Errorf("%w: anchor %d gives another header at the trusted height, signed by more than a third of its set", cmtlight.ErrLightClientAttack, i)
		}
		liars = append(liars, i)
	}
	return liars, nil
}

func (l *Light) options() []cmtlight.Option {
	return []cmtlight.Option{cmtlight.SkippingVerification(trustLevel), cmtlight.MaxClockDrift(l.cfg.ClockDrift), cmtlight.MaxBlockLag(l.cfg.BlockLag),
		cmtlight.ConfirmationFunction(func(string) bool { return false })}
}

func (l *Light) providers() (provider.Provider, []provider.Provider) {
	ps := make([]provider.Provider, 0, max(len(l.rpcs), 2))
	for k := range l.rpcs {
		ps = append(ps, l.provider((l.primary+k)%len(l.rpcs)))
	}
	if len(ps) == 1 {
		ps = append(ps, l.provider(0))
	}
	return ps[0], ps[1:]
}

func (l *Light) provider(i int) provider.Provider {
	return &guarded{p: lighthttp.NewWithClient(l.cfg.ChainID, l.rpcs[i].c), i: i, pool: l.pool}
}

func (l *Light) rotate() {
	l.primary = (l.primary + 1) % len(l.rpcs)
	primary, witnesses := l.providers()
	if c, err := cmtlight.NewClientFromTrustedStore(l.cfg.ChainID, l.cfg.TrustPeriod, primary, witnesses,
		lightdb.New(l.db, l.cfg.ChainID), l.options()...); err == nil {
		l.c = c
	}
}

func (l *Light) Close() error { return l.db.Close() }

func (l *Light) Latest(ctx context.Context, now time.Time) (*block.Header, error) {
	lb, err := l.latest(ctx, now)
	if err != nil {
		return nil, classify(err)
	}
	h, err := Header(lb.Header)
	if err != nil {
		return nil, err
	}
	return &h, nil
}

func Header(h *types.Header) (block.Header, error) {
	out, err := cmtblock.Header(h)
	if err != nil {
		return block.Header{}, fmt.Errorf("%w: %w", follow.ErrSource, err)
	}
	return out, nil
}

func (l *Light) latest(ctx context.Context, now time.Time) (*types.LightBlock, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, l.cfg.Timeout)
	defer cancel()
	h, err := l.c.LastTrustedHeight()
	if err != nil {
		return nil, err
	}
	heads := l.pool.heads(ctx, l.tips)
	if len(heads) == 0 {
		return nil, ErrNoHeads
	}
	t := target(heads, len(l.rpcs))
	l.pool.revive(t)
	if t > h {
		if _, err := l.c.VerifyLightBlockAtHeight(ctx, t, now); err != nil {
			l.rotate()
			return nil, err
		}
		if h, err = l.c.LastTrustedHeight(); err != nil {
			return nil, err
		}
	}
	switch {
	case h > l.top:
		l.top, l.moved = h, time.Now()
	case time.Since(l.moved) > l.cfg.Stall:
		l.rotate()
		l.moved = time.Now()
	}
	return l.c.TrustedLightBlock(h)
}

func (l *Light) Trusted() (uint64, [32]byte, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var hash [32]byte
	h, err := l.c.LastTrustedHeight()
	if err != nil || h < 1 {
		return 0, hash, follow.ErrBlock
	}
	lb, err := l.c.TrustedLightBlock(h)
	if err != nil || len(lb.Hash()) != 32 {
		return 0, hash, follow.ErrBlock
	}
	copy(hash[:], lb.Hash())
	return uint64(h), hash, nil
}

func (l *Light) verify(height int64, now time.Time) (*types.LightBlock, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	first, err := l.c.FirstTrustedHeight()
	if err != nil {
		return nil, err
	}
	if height < first {
		return nil, ErrBelow
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.cfg.Timeout)
	defer cancel()
	lb, err := l.c.VerifyLightBlockAtHeight(ctx, height, now)
	if err != nil {
		l.rotate()
	}
	return lb, err
}

func (l *Light) HeaderCheck(now func() time.Time, settle func(*block.Header) error) fresh.HeaderCheck {
	return func(height uint64, hash [32]byte) (fresh.Head, error) {
		if height == 0 || height > 1<<62 {
			return fresh.Head{}, follow.ErrBlock
		}
		lb, err := l.verify(int64(height), now())
		if err != nil {
			return fresh.Head{}, classify(err)
		}
		if !bytes.Equal(lb.Hash(), hash[:]) || lb.Time.Unix() <= 0 {
			return fresh.Head{}, follow.ErrBlock
		}
		h, err := Header(lb.Header)
		if err != nil {
			return fresh.Head{}, err
		}
		if err := settle(&h); err != nil {
			return fresh.Head{}, err
		}
		return fresh.Head{Height: height, Time: uint64(lb.Time.Unix())}, nil
	}
}

type limited struct {
	rc     io.ReadCloser
	n      int64
	cancel context.CancelFunc
}

func (r *limited) Read(p []byte) (int, error) {
	if r.n <= 0 {
		return 0, follow.ErrTooLong
	}
	if int64(len(p)) > r.n {
		p = p[:r.n]
	}
	n, err := r.rc.Read(p)
	r.n -= int64(n)
	return n, err
}

func (r *limited) Close() error {
	defer r.cancel()
	return r.rc.Close()
}

type limitTransport struct {
	rt      http.RoundTripper
	max     int64
	timeout time.Duration
}

func (t *limitTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(req.Context(), t.timeout)
	res, err := t.rt.RoundTrip(req.WithContext(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	res.Body = &limited{rc: res.Body, n: t.max + 1, cancel: cancel}
	return res, nil
}

type RPC struct {
	c       *rpchttp.HTTP
	timeout time.Duration
}

func NewRPC(addr string, timeout time.Duration, maxAnswer int64, tc *tls.Config, dial func(ctx context.Context, network, addr string) (net.Conn, error)) (*RPC, error) {
	if timeout <= 0 || maxAnswer <= 0 || tc == nil {
		return nil, follow.ErrConfig
	}
	rt := &http.Transport{TLSClientConfig: tc, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute, DialContext: dial}
	hc := &http.Client{Transport: &limitTransport{rt: rt, max: maxAnswer, timeout: timeout}}
	c, err := rpchttp.NewWithClient(addr, "/websocket", hc)
	if err != nil {
		return nil, err
	}
	return &RPC{c: c, timeout: timeout}, nil
}

func (r *RPC) Head(ctx context.Context) (int64, error) {
	res, err := r.c.Status(ctx)
	if err != nil {
		return 0, err
	}
	return res.SyncInfo.LatestBlockHeight, nil
}

func (r *RPC) Block(ctx context.Context, height int64) (*types.Block, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	res, err := r.c.Block(ctx, &height)
	if err != nil {
		return nil, err
	}
	return res.Block, nil
}

func (r *RPC) Commit(ctx context.Context, height int64) (*types.SignedHeader, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	res, err := r.c.Commit(ctx, &height)
	if err != nil {
		return nil, err
	}
	return &res.SignedHeader, nil
}

func (r *RPC) Header(ctx context.Context, height int64) (*types.Header, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	res, err := r.c.Header(ctx, &height)
	if err != nil {
		return nil, err
	}
	return res.Header, nil
}
