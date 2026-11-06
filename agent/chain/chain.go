package chain

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/follow/light"
	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
)

var (
	ErrGenesis = errors.New("agent: the ledger was made from another genesis")
	ErrPartial = errors.New("agent: the ledger directory has no genesis; remove it to start anew")
	ErrKeys    = errors.New("agent: no anchor keys from the state")
)

type Params struct {
	Genesis   string
	Dir       string
	Anchors   []config.Anchor
	Light     config.Light
	Freshness config.Freshness
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)
}

type Chain struct {
	Genesis  *genesis.Genesis
	ChainID  []byte
	Ledger   *ledger.Ledger
	Light    *light.Light
	Gate     *gate.Gate
	Follower Stepper
	Now      func() time.Time
	HTTP     *http.Client
	keys     atomic.Pointer[[]fresh.Anchor]
	pinned   []fresh.Anchor
}

type Stepper interface {
	Step(ctx context.Context) (bool, error)
}

type system struct{}

func (system) Seconds() (uint64, error)    { return clock.Seconds() }
func (system) Boot() (fresh.BootID, error) { return clock.Boot() }

func Genesis(path string) (*genesis.Genesis, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	g, err := genesis.Parse(b)
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func Open(p Params, log *slog.Logger) (*Chain, error) {
	g, err := Genesis(p.Genesis)
	if err != nil {
		return nil, err
	}
	l, err := openLedger(filepath.Join(p.Dir, "ledger"), g)
	if err != nil {
		return nil, err
	}
	if n := l.Cut(); n > 0 {
		log.Warn("the ledger's last record was torn and is cut; its block is fetched again", "bytes", n, "height", l.Height())
	}
	c := &Chain{Genesis: g, ChainID: []byte(g.ChainID), Ledger: l}
	var pins []genesis.Key
	for _, an := range p.Anchors {
		if an.Key != nil {
			pins = append(pins, *an.Key)
		}
	}
	if c.pinned, err = anchortls.Pinned(pins); err != nil {
		return nil, err
	}
	if err := c.publish(); err != nil {
		return nil, err
	}
	c.Now = func() time.Time {
		if c.Gate == nil {
			return time.Now()
		}
		return c.Gate.Now()
	}
	tc := anchortls.Client(c.ChainID, c.Keys, c.Now)
	c.HTTP = &http.Client{Transport: &http.Transport{TLSClientConfig: tc, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute, DialContext: p.Dial}}
	fc := &http.Client{Transport: c.HTTP.Transport, Timeout: time.Duration(p.Freshness.Timeout)}
	var rpcs []string
	var sources []follow.Source
	var endpoints []gate.Endpoint
	for _, an := range p.Anchors {
		rpcs = append(rpcs, an.URL)
		s, err := follow.NewHTTPBlocks(an.URL, c.HTTP, time.Duration(p.Light.Timeout), p.Light.MaxAnswer)
		if err != nil {
			return nil, err
		}
		sources = append(sources, s)
		endpoints = append(endpoints, gate.NewHTTP(an.URL, fc))
	}
	lc := p.Light
	hash, err := lc.Hash()
	if err != nil {
		return nil, err
	}
	if c.Light, err = light.New(light.Config{ChainID: g.ChainID, TrustHeight: lc.TrustHeight, TrustHash: hash,
		TrustPeriod: time.Duration(lc.TrustPeriod), ClockDrift: time.Duration(lc.ClockDrift), BlockLag: time.Duration(lc.BlockLag),
		Timeout: time.Duration(lc.Timeout), MaxAnswer: lc.MaxAnswer, Stall: time.Duration(lc.Stall),
		WitnessWait: time.Duration(lc.WitnessWait), Slow: time.Duration(lc.Slow), WitnessTimeout: time.Duration(lc.WitnessTimeout), Bench: time.Duration(lc.Bench), BenchMax: time.Duration(lc.BenchMax), Dir: filepath.Join(p.Dir, "light"), RPC: rpcs, TLS: tc, Dial: p.Dial}); err != nil {
		return nil, err
	}
	f := follow.New(l, c.Light, sources, c.Now, time.Duration(lc.TrustPeriod))
	c.Follower = f
	fp := fresh.Params{TTL: uint64(time.Duration(p.Freshness.TTL) / time.Second), Slack: uint64(time.Duration(p.Freshness.Slack) / time.Second)}
	if c.Gate, err = gate.New(gate.Config{ChainID: c.ChainID, Params: fp, Timeout: time.Duration(p.Freshness.Timeout), SavePath: filepath.Join(p.Dir, "fresh")},
		endpoints, c.Light.HeaderCheck(c.Now, f.Settle), system{}, time.Now); err != nil {
		c.Light.Close()
		return nil, err
	}
	if c.Gate.Damaged() {
		log.Warn("the saved freshness round is damaged; starting stale")
	}
	return c, nil
}

func (c *Chain) Close() { c.Light.Close() }

func (c *Chain) Keys() ([]fresh.Anchor, error) {
	if k := c.keys.Load(); k != nil {
		return *k, nil
	}
	return nil, ErrKeys
}

func (c *Chain) publish() error {
	k, err := gate.Anchors(c.Ledger.State())
	if err != nil {
		return err
	}
	k = anchortls.With(k, c.pinned)
	c.keys.Store(&k)
	return nil
}

func (c *Chain) Step(ctx context.Context) (bool, error) {
	ok, err := c.Follower.Step(ctx)
	if ok {
		if perr := c.publish(); perr != nil {
			return false, perr
		}
	}
	return ok, err
}

func openLedger(dir string, g *genesis.Genesis) (*ledger.Ledger, error) {
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := ledger.Init(dir, g); err != nil {
			return nil, err
		}
	} else if _, err := os.Stat(filepath.Join(dir, ledger.GenesisFile)); errors.Is(err, fs.ErrNotExist) {
		return nil, ErrPartial
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		return nil, err
	}
	lg := l.Genesis()
	have, err1 := genesis.Marshal(&lg)
	want, err2 := genesis.Marshal(g)
	if err1 != nil || err2 != nil || !bytes.Equal(have, want) {
		return nil, ErrGenesis
	}
	return l, nil
}
