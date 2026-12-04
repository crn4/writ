package chain

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/agent/clock"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/roster"
)

var (
	ErrGenesis = errors.New("agent: the ledger was made from another genesis")
	ErrKeys    = errors.New("agent: no anchor keys from the state")
)

const (
	strandedFile = "ledger.stranded"
	headFile     = "head"
	freshFile    = "fresh"
)

type Params struct {
	Genesis   string
	Dir       string
	Anchors   []config.Anchor
	RelayPort uint16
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
	ask       time.Duration
	check     time.Duration
	headPath  string
	saved     follow.Saved
	published uint64
	keys      atomic.Pointer[[]fresh.Anchor]
	pinned    []fresh.Anchor
	unpinned  bool
	timed     bool
	ctx       context.Context
	boot      []roster.Boot
	relayPort uint16
	light     config.Light
	fresh     *http.Client
	roster    atomic.Pointer[roster.Roster]
	onRoster  func(*roster.Roster)
}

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

func Open(ctx context.Context, p Params, log *slog.Logger) (*Chain, error) {
	g, err := Genesis(p.Genesis)
	if err != nil {
		return nil, err
	}
	hash, err := p.Light.Hash()
	if err != nil {
		return nil, err
	}
	root := follow.Trust{Height: p.Light.TrustHeight, Hash: [32]byte(hash)}
	if cleared, err := follow.ClearPartial(filepath.Join(p.Dir, "ledger")); err != nil {
		return nil, err
	} else if cleared {
		log.Warn("the ledger directory has no genesis; it is removed and built again")
	}
	booted := false
	if p.Light.Snapshot && root.Height >= 2 {
		booted = boot(ctx, p, g, root, log)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	headPath, ledgerDir, freshPath := filepath.Join(p.Dir, headFile), filepath.Join(p.Dir, "ledger"), filepath.Join(p.Dir, freshFile)
	saved, l, err := bind(ledgerDir, headPath, freshPath, g, root, log)
	if err != nil {
		return nil, err
	}
	marker := filepath.Join(p.Dir, strandedFile)
	if !booted && p.Light.Snapshot && root.Height >= 2 && l.Height() < uint64(root.Height) && !follow.StrandTried(marker, root) && strandedBelow(ctx, p, g, l.Height()) && ctx.Err() == nil {
		log.Warn("the anchors no longer hold the blocks above the ledger; it starts again from a snapshot below the trusted block", "ledger", l.Height(), "trusted", root.Height)
		if err := follow.Strand(marker, root, ledgerDir); err != nil {
			return nil, errors.Join(err, follow.Unstrand(marker))
		}
		boot(ctx, p, g, root, log)
		if err := follow.Unstrand(marker); err != nil {
			log.Warn("removing the record of a snapshot attempt", "err", err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if saved, l, err = bind(ledgerDir, headPath, freshPath, g, root, log); err != nil {
			return nil, err
		}
	}
	if n := l.Cut(); n > 0 {
		log.Warn("the ledger's last record was torn and is cut; its block is fetched again", "bytes", n, "height", l.Height())
	}
	c := &Chain{ctx: ctx, Genesis: g, ChainID: []byte(g.ChainID), Ledger: l, saved: saved, headPath: headPath, boot: bootFrom(p.Anchors), relayPort: p.RelayPort, light: p.Light, log: log}
	if c.pinned, err = pinnedKeys(p.Anchors); err != nil {
		return nil, err
	}
	if err := c.publish(false); err != nil {
		return nil, err
	}
	c.Now = func() time.Time { return c.Gate.Now() }
	tc := anchortls.Client(c.ChainID, c.Keys, c.Now)
	c.HTTP = anchortls.NewClient(tc, anchortls.Options{Dial: p.Dial, IdleConns: 4, IdleTimeout: time.Minute})
	c.fresh = anchortls.WithTimeout(c.HTTP, time.Duration(p.Freshness.Timeout))
	r := c.build()
	sources, tips, endpoints, err := c.links(&r)
	if err != nil {
		return nil, err
	}
	c.roster.Store(&r)
	lc := p.Light
	if c.Pinned, err = follow.NewPinned(l, root, sources, c.Now, time.Duration(lc.TrustPeriod), time.Duration(lc.ClockDrift)); err != nil {
		return nil, err
	}
	if err := c.Pinned.SetSources(sources, tips); err != nil {
		return nil, err
	}
	c.Pinned.SetLog(log)
	c.Pinned.SetWitness(time.Duration(lc.HeadTimeout))
	c.ask, c.check = time.Duration(lc.HeadTimeout), time.Duration(lc.Timeout)
	c.published = l.Height()
	if saved.Root == root {
		c.Pinned.Resume(saved.Head)
	}
	if c.Gate, err = gate.New(gate.Config{ChainID: c.ChainID, Rule: p.Freshness.Rule(p.Light.TrustPeriod), Timeout: time.Duration(p.Freshness.Timeout), SavePath: filepath.Join(p.Dir, freshFile), Trusted: uint64(max(p.Light.TrustHeight, 0)), Drift: time.Duration(p.Light.ClockDrift),
		Log: log, LogEvery: time.Duration(p.Freshness.LogEvery)},
		endpoints, c.headerCheck, c.sets, clock.System{}, time.Now); err != nil {
		return nil, err
	}
	c.Pinned.SetBase(c.Gate.Granted)
	c.Pinned.SetLive(c.Gate.Live)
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

func (c *Chain) publish(trusted bool) error {
	k, err := gate.Anchors(c.Ledger.State())
	if err != nil {
		return err
	}
	if !trusted {
		k = anchortls.With(k, c.pinned)
	}
	c.keys.Store(&k)
	return nil
}

func (c *Chain) Roster() *roster.Roster { return c.roster.Load() }

func (c *Chain) SetOnRoster(f func(*roster.Roster)) { c.onRoster = f }

func (c *Chain) build() roster.Roster {
	r := roster.Build(c.Ledger.State(), c.boot, c.relayPort)
	if r.Ignored > 0 {
		if old := c.roster.Load(); old == nil {
			c.log.Info("the anchors of the configuration are only the first contact: every anchor of the set has an address in the state", "configured", r.Ignored)
		} else if old.Ignored == 0 {
			c.log.Warn("the anchors of the configuration are not used: every anchor of the set has an address in the state", "configured", r.Ignored)
		}
	}
	return r
}

func (c *Chain) links(r *roster.Roster) ([]follow.Through, []follow.Tip, []gate.Entry, error) {
	sources := make([]follow.Through, 0, len(r.Entries))
	tips := make([]follow.Tip, 0, len(r.Entries))
	endpoints := make([]gate.Entry, 0, len(r.Entries))
	for i := range r.Entries {
		e := &r.Entries[i]
		s, err := follow.NewHTTPBlocks(e.URL, c.HTTP, time.Duration(c.light.Timeout), c.light.MaxAnswer)
		if err != nil {
			return nil, nil, nil, err
		}
		tip, err := follow.NewHTTPTip(e.URL, c.HTTP, c.light.MaxStatus)
		if err != nil {
			return nil, nil, nil, err
		}
		sources, tips = append(sources, s), append(tips, tip)
		endpoints = append(endpoints, gate.Entry{Name: e.URL, Anchor: e.Anchor, Endpoint: gate.NewHTTP(e.URL, c.fresh)})
	}
	return sources, tips, endpoints, nil
}

func (c *Chain) rebuild() error {
	r := c.build()
	if r.Same(c.roster.Load()) {
		return nil
	}
	sources, tips, endpoints, err := c.links(&r)
	if err != nil {
		return err
	}
	if err := c.Pinned.SetSources(sources, tips); err != nil {
		return err
	}
	c.Gate.SetEndpoints(endpoints)
	c.roster.Store(&r)
	c.log.Info("the anchors changed", "anchors", r.URLs())
	if c.onRoster != nil {
		c.onRoster(&r)
	}
	return nil
}

func (c *Chain) Step(ctx context.Context) (bool, error) {
	if st, err := c.Pinned.Standing(); st == follow.Refused {
		return false, err
	}
	timed := c.noteTimed(c.Gate.Timed())
	h, err := follow.Target(ctx, c.Pinned.Tips(), c.ask)
	if err != nil || !timed {
		return false, err
	}
	return c.climbed(c.Pinned.Climb(ctx, h))
}

func (c *Chain) climbed(ok bool, err error) (bool, error) {
	return ok, errors.Join(err, c.settle())
}

func (c *Chain) noteTimed(timed bool) bool {
	if timed && !c.timed {
		c.HTTP.CloseIdleConnections()
	}
	c.timed = timed
	return timed
}

func (c *Chain) sets(height uint64) ([]fresh.Signer, bool) {
	anchors, ok := c.Ledger.AnchorsAfter(height)
	if !ok {
		return nil, false
	}
	return anchortls.Signers(c.Ledger.State(), anchors)
}

func (c *Chain) headerCheck(height uint64, hash [32]byte) (fresh.Head, error) {
	ctx, cancel := context.WithTimeout(c.ctx, c.check)
	defer cancel()
	return c.Pinned.Head(ctx, height, hash)
}

func (c *Chain) Due(applied uint64) bool { return c.Gate.Due(applied) }

func (c *Chain) Fresh() bool { return c.Gate.Fresh() }

func (c *Chain) Round(ctx context.Context, anchors []fresh.Anchor, height func() uint64) (bool, error) {
	ok, err := c.Gate.Round(ctx, anchors, height)
	return ok, errors.Join(err, c.settle())
}

func (c *Chain) settle() error {
	st, _ := c.Pinned.Standing()
	trusted := st == follow.Trusted
	err := c.reroster(trusted)
	c.keepHead()
	return err
}

func (c *Chain) reroster(trusted bool) error {
	h := c.Ledger.Height()
	if h == c.published && trusted == c.unpinned {
		return nil
	}
	if err := c.publish(trusted); err != nil {
		return fmt.Errorf("anchor keys: %w", err)
	}
	if err := c.rebuild(); err != nil {
		return fmt.Errorf("anchors: %w", err)
	}
	c.published, c.unpinned = h, trusted
	return nil
}

func (c *Chain) keepHead() {
	if next := c.Pinned.Saved(c.saved); next != c.saved {
		if err := follow.SaveSaved(c.headPath, next); err != nil {
			c.log.Warn("saving the trusted head", "err", err)
		} else {
			c.saved = next
		}
	}
}

func (c *Chain) Trusted() (uint64, [32]byte, error) {
	last := c.Pinned.Last()
	if last.Height < 1 {
		return 0, [32]byte{}, follow.ErrBlock
	}
	return uint64(last.Height), last.Hash, nil
}

func pinnedKeys(anchors []config.Anchor) ([]fresh.Anchor, error) {
	var pins []genesis.Key
	for _, an := range anchors {
		if an.Key != nil {
			pins = append(pins, *an.Key)
		}
	}
	return anchortls.Pinned(pins)
}

func boot(ctx context.Context, p Params, g *genesis.Genesis, root follow.Trust, log *slog.Logger) bool {
	dir := filepath.Join(p.Dir, "ledger")
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		return false
	}
	blocks, done, err := snapshotSources(p, g)
	if err != nil {
		return false
	}
	defer done()
	sources := make([]follow.SnapshotSource, len(blocks))
	for i, b := range blocks {
		sources[i] = b
	}
	b := follow.Boot{Dir: dir, Genesis: g, Root: root, Sources: sources, Now: time.Now, Trust: time.Duration(p.Light.TrustPeriod),
		Drift: time.Duration(p.Light.ClockDrift), Max: uint64(p.Light.MaxSnapshot), Threads: min(4, runtime.GOMAXPROCS(0))}
	try, cancel := context.WithTimeout(ctx, time.Duration(p.Light.SnapshotFor))
	defer cancel()
	start := time.Now()
	h, err := b.Run(try)
	if err != nil && ctx.Err() != nil {
		log.Info("the snapshot attempt stopped")
		return true
	}
	if err != nil {
		log.Warn("not started from a snapshot; the ledger is replayed from the genesis", "err", err)
		return true
	}
	log.Info("started from a snapshot", "height", h, "trusted", root.Height, "took", time.Since(start))
	if err := os.Remove(filepath.Join(p.Dir, headFile)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Warn("removing a trusted head left without a ledger", "err", err)
	}
	return true
}

func snapshotSources(p Params, g *genesis.Genesis) ([]*follow.HTTPBlocks, func(), error) {
	st, err := g.State()
	if err != nil {
		return nil, nil, err
	}
	keys, err := gate.Anchors(st)
	if err != nil {
		return nil, nil, err
	}
	pinned, err := pinnedKeys(p.Anchors)
	if err != nil {
		return nil, nil, err
	}
	keys = anchortls.With(keys, pinned)
	tc := anchortls.Client([]byte(g.ChainID), func() ([]fresh.Anchor, error) { return keys, nil }, time.Now)
	client := anchortls.NewClient(tc, anchortls.Options{Dial: p.Dial, IdleConns: 4, IdleTimeout: time.Minute})
	var sources []*follow.HTTPBlocks
	for _, an := range p.Anchors {
		s, err := follow.NewHTTPBlocks(an.URL, client, time.Duration(p.Light.Timeout), p.Light.MaxAnswer)
		if err != nil {
			client.CloseIdleConnections()
			return nil, nil, err
		}
		sources = append(sources, s)
	}
	return sources, client.CloseIdleConnections, nil
}

func strandedBelow(ctx context.Context, p Params, g *genesis.Genesis, from uint64) bool {
	sources, done, err := snapshotSources(p, g)
	if err != nil {
		return false
	}
	defer done()
	return follow.Stranded(ctx, sources, from)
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
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if err := ledger.Init(dir, g); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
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

func bootFrom(anchors []config.Anchor) []roster.Boot {
	out := make([]roster.Boot, len(anchors))
	for i := range anchors {
		a := &anchors[i]
		out[i].URL = a.URL
		out[i].Reflect, _ = netip.ParseAddrPort(a.Reflect)
		out[i].Relay, _ = netip.ParseAddrPort(a.Relay)
	}
	return out
}
