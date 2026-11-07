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

const (
	headFile  = "head"
	freshFile = "fresh"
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
	Genesis   *genesis.Genesis
	ChainID   []byte
	Ledger    *ledger.Ledger
	Pinned    *follow.Pinned
	Gate      *gate.Gate
	Now       func() time.Time
	HTTP      *http.Client
	log       *slog.Logger
	tips      []follow.Tip
	ask       time.Duration
	check     time.Duration
	headPath  string
	saved     follow.Saved
	published uint64
	keys      atomic.Pointer[[]fresh.Anchor]
	pinned    []fresh.Anchor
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
	hash, err := p.Light.Hash()
	if err != nil {
		return nil, err
	}
	root := follow.Trust{Height: p.Light.TrustHeight, Hash: [32]byte(hash)}
	headPath := filepath.Join(p.Dir, headFile)
	saved, l, err := bind(filepath.Join(p.Dir, "ledger"), headPath, filepath.Join(p.Dir, freshFile), g, root, log)
	if err != nil {
		return nil, err
	}
	if n := l.Cut(); n > 0 {
		log.Warn("the ledger's last record was torn and is cut; its block is fetched again", "bytes", n, "height", l.Height())
	}
	c := &Chain{Genesis: g, ChainID: []byte(g.ChainID), Ledger: l, saved: saved, headPath: headPath}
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
	var sources []follow.Through
	var endpoints []gate.Endpoint
	for _, an := range p.Anchors {
		s, err := follow.NewHTTPBlocks(an.URL, c.HTTP, time.Duration(p.Light.Timeout), p.Light.MaxAnswer)
		if err != nil {
			return nil, err
		}
		tip, err := follow.NewHTTPTip(an.URL, c.HTTP, p.Light.MaxStatus)
		if err != nil {
			return nil, err
		}
		sources, c.tips = append(sources, s), append(c.tips, tip)
		endpoints = append(endpoints, gate.NewHTTP(an.URL, fc))
	}
	lc := p.Light
	if c.Pinned, err = follow.NewPinned(l, root, sources, c.Now, time.Duration(lc.TrustPeriod), time.Duration(lc.ClockDrift)); err != nil {
		return nil, err
	}
	c.Pinned.SetLog(log)
	c.Pinned.SetWitness(time.Duration(lc.HeadTimeout))
	c.log, c.ask, c.check = log, time.Duration(lc.HeadTimeout), time.Duration(lc.Timeout)
	c.published = l.Height()
	if saved.Root == root {
		c.Pinned.Resume(saved.Head)
	}
	fp := fresh.Params{TTL: uint64(time.Duration(p.Freshness.TTL) / time.Second), Slack: uint64(time.Duration(p.Freshness.Slack) / time.Second)}
	if c.Gate, err = gate.New(gate.Config{ChainID: c.ChainID, Params: fp, Timeout: time.Duration(p.Freshness.Timeout), SavePath: filepath.Join(p.Dir, freshFile)},
		endpoints, c.headerCheck, system{}, time.Now); err != nil {
		return nil, err
	}
	if c.Gate.Damaged() {
		log.Warn("the saved freshness round is damaged; starting stale")
	}
	return c, nil
}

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
	if st, err := c.Pinned.Standing(); st == follow.Refused {
		return false, err
	}
	h, err := follow.Target(ctx, c.tips, c.ask)
	if err != nil {
		return false, err
	}
	ok, err := c.Pinned.Climb(ctx, h)
	if serr := c.settle(); serr != nil {
		return false, serr
	}
	return ok, err
}

func (c *Chain) headerCheck(height uint64, hash [32]byte) (fresh.Head, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.check)
	defer cancel()
	h, err := c.Pinned.Head(ctx, height, hash)
	if serr := c.settle(); serr != nil && err == nil {
		c.log.Warn("anchor keys", "err", serr)
	}
	return h, err
}

func (c *Chain) settle() error {
	if h := c.Ledger.Height(); h != c.published {
		if err := c.publish(); err != nil {
			return err
		}
		c.published = h
	}
	if next := c.Pinned.Saved(c.saved); next != c.saved {
		if err := follow.SaveSaved(c.headPath, next); err != nil {
			c.log.Warn("saving the trusted head", "err", err)
		} else {
			c.saved = next
		}
	}
	return nil
}

func (c *Chain) Trusted() (uint64, [32]byte, error) {
	last := c.Pinned.Last()
	if last.Height < 1 {
		return 0, [32]byte{}, follow.ErrBlock
	}
	return uint64(last.Height), last.Hash, nil
}

func bind(dir, headPath, freshPath string, g *genesis.Genesis, root follow.Trust, log *slog.Logger) (follow.Saved, *ledger.Ledger, error) {
	l, err := openLedger(dir, g)
	if err != nil {
		return follow.Saved{}, nil, err
	}
	saved, err := follow.LoadSaved(headPath)
	var have *follow.Saved
	switch {
	case err == nil:
		have = &saved
	case errors.Is(err, fs.ErrNotExist):
		saved = follow.Saved{Root: root}
	default:
		log.Warn("the saved head is damaged", "err", err)
		saved, have = follow.Saved{}, &follow.Saved{}
	}
	if follow.Bound(l, root, have) == nil {
		return saved, l, nil
	}
	log.Warn("the trusted block is not the one the ledger was built under and not above it; the ledger is replayed from the genesis", "trusted", root.Height, "ledger", l.Height())
	for _, path := range []string{freshPath, dir, headPath} {
		if err := os.RemoveAll(path); err != nil {
			return follow.Saved{}, nil, err
		}
	}
	l, err = openLedger(dir, g)
	return follow.Saved{}, l, err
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
