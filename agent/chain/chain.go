package chain

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/roster"
)

var (
	ErrGenesis = errors.New("agent: the ledger was made from another genesis")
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
	RelayPort uint16
	Light     config.Light
	Freshness config.Freshness
	Dial      func(ctx context.Context, network, addr string) (net.Conn, error)
	Wall      func() time.Time
	Waiting   func(on bool, err error)
}

type Chain struct {
	*Live
	Genesis       *genesis.Genesis
	ChainID       []byte
	log           *slog.Logger
	ask           time.Duration
	headPath      string
	saved         follow.Saved
	strandable    bool
	strandedPause time.Duration
	fails         int
	stopAt        time.Time
	stopsAt       atomic.Int64
	wall          func() time.Time
	below         atomic.Bool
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
	wall := p.Wall
	if wall == nil {
		wall = time.Now
	}
	if restored, err := follow.Settle(filepath.Join(p.Dir, "ledger")); err != nil {
		return nil, err
	} else if restored {
		log.Warn("a replacement of the ledger was cut short; the old ledger is put back")
	}
	if cleared, err := follow.ClearPartial(filepath.Join(p.Dir, "ledger")); err != nil {
		return nil, err
	} else if cleared {
		log.Warn("the ledger directory has no genesis; it is removed and built again")
	}
	snap, err := snapshotOf(&p, g, log)
	if err != nil {
		return nil, err
	}
	booted, started := false, false
	if p.Light.Snapshot && root.Height >= 2 {
		if booted, started, err = snap.Boot(ctx, filepath.Join(p.Dir, "ledger"), root); err != nil {
			return nil, err
		} else if started {
			removeHead(filepath.Join(p.Dir, headFile), log)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	headPath, ledgerDir, freshPath := filepath.Join(p.Dir, headFile), filepath.Join(p.Dir, "ledger"), filepath.Join(p.Dir, freshFile)
	saved, l, err := bind(ledgerDir, headPath, freshPath, g, root, log)
	if err != nil {
		return nil, err
	}
	strandable, fails := booted && !started, 0
	if !booted && p.Light.Snapshot && root.Height >= 2 && l.Height() < uint64(root.Height) {
		known, _ := ledgerAnchors(l.State())
		snap.URLs = BesideURLs(l.State(), bootFrom(p.Anchors), p.RelayPort, snap.URLs)
		got, err := snap.Beside(ctx, ledgerDir, root, l.Height(), known, func() error { return dropHead(headPath) })
		strandable, fails = got.Stranding, got.Fails
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if got.Replaced {
			if saved, l, err = bind(ledgerDir, headPath, freshPath, g, root, log); err != nil {
				return nil, err
			}
		}
	}
	if n := l.Cut(); n > 0 {
		log.Warn("the ledger's last record was torn and is cut; its block is fetched again", "bytes", n, "height", l.Height())
	}
	c := &Chain{Genesis: g, ChainID: []byte(g.ChainID), saved: saved, headPath: headPath, log: log, strandable: strandable, strandedPause: strandedPause(time.Duration(p.Light.StrandedPause), time.Duration(p.Light.StrandedPauseMax), fails), fails: fails, wall: wall}
	lc := p.Light
	live, sources, tips, endpoints, err := NewLive(LiveConfig{ChainID: c.ChainID, Ledger: l, Pins: snap.Pins, Boot: bootFrom(p.Anchors), RelayPort: p.RelayPort,
		Options: anchortls.Options{Dial: p.Dial, IdleConns: 4, IdleTimeout: time.Minute}, FreshTimeout: time.Duration(p.Freshness.Timeout),
		Blocks: time.Duration(lc.Timeout), MaxAnswer: lc.MaxAnswer, MaxStatus: lc.MaxStatus, Check: time.Duration(lc.Timeout), Source: "configuration", Ctx: ctx, Log: log})
	if err != nil {
		return nil, err
	}
	c.Live = live
	if c.Pinned, err = follow.NewPinned(l, root, sources, c.Now, time.Duration(lc.TrustPeriod), time.Duration(lc.ClockDrift)); err != nil {
		return nil, err
	}
	if err := c.Pinned.SetSources(sources, tips); err != nil {
		return nil, err
	}
	c.Pinned.SetLog(log)
	c.Pinned.SetWitness(time.Duration(lc.HeadTimeout))
	c.ask = time.Duration(lc.HeadTimeout)
	if saved.Root == root {
		c.Pinned.Resume(saved.Head)
	}
	if c.Gate, err = gate.New(gate.Config{ChainID: c.ChainID, Rule: p.Freshness.Rule(p.Light.TrustPeriod), Timeout: time.Duration(p.Freshness.Timeout), SavePath: filepath.Join(p.Dir, freshFile), Trusted: uint64(max(p.Light.TrustHeight, 0)), Drift: time.Duration(p.Light.ClockDrift),
		Log: log, LogEvery: time.Duration(p.Freshness.LogEvery)},
		endpoints, c.check, c.Sets, clock.System{}, wall); err != nil {
		return nil, err
	}
	c.Pinned.SetBase(c.Gate.Granted)
	c.Pinned.SetLive(c.Gate.Live)
	c.Gate.SetRefresh(c.Refresh)
	if c.Gate.Damaged() {
		log.Warn("the saved freshness round is damaged; starting stale")
	}
	return c, nil
}

func (c *Chain) Step(ctx context.Context) (bool, error) {
	if err := c.checkStranded(); err != nil {
		return false, err
	}
	if st, err := c.Pinned.Standing(); st == follow.Refused {
		return false, err
	}
	timed := c.NoteTimed(c.Gate.Timed())
	h, err := follow.Target(ctx, c.Pinned.Tips(), c.ask)
	if err != nil || !timed {
		return false, err
	}
	return c.climbed(c.Pinned.Climb(ctx, h))
}

func (c *Chain) checkStranded() error {
	if st, _ := c.Pinned.Standing(); !c.strandable || st != follow.Pending {
		c.stopAt = time.Time{}
		c.stopsAt.Store(0)
		return nil
	}
	now := c.wall()
	if c.stopAt.IsZero() {
		if !c.evidence() {
			return nil
		}
		d := c.strandedPause/2 + rand.N(c.strandedPause/2+1)
		c.stopAt = now.Add(d)
		c.stopsAt.Store(c.stopAt.Unix())
		c.log.Warn("the node cannot reach its trusted block from its ledger; it stops after a pause so that the next start takes a snapshot below the trusted block", "pause", d, "failed", c.fails)
		return nil
	}
	if now.Before(c.stopAt) {
		return nil
	}
	return follow.ErrStranded
}

func (c *Chain) evidence() bool {
	return c.below.Load() || c.upgrade.Load() || c.Gate.Unknown()
}

func (c *Chain) Stranding() (fails int, stopsAt int64) {
	return c.fails, c.stopsAt.Load()
}

func RefusalTerm(base, most time.Duration) func(fails int) time.Duration {
	return func(fails int) time.Duration { return strandedPause(base, most, fails) }
}

func strandedPause(base, most time.Duration, fails int) time.Duration {
	d := base
	for range min(fails, 62) {
		if d >= most {
			break
		}
		d *= 2
	}
	return max(min(d, most), base)
}

func (c *Chain) noteBelow(err error) {
	if errors.Is(err, follow.ErrBelowBase) {
		c.below.Store(true)
	}
}

func (c *Chain) check(height uint64, hash [32]byte) (fresh.Head, error) {
	h, err := c.Check(height, hash)
	c.noteBelow(err)
	return h, err
}

func (c *Chain) climbed(ok bool, err error) (bool, error) {
	return ok, errors.Join(err, c.settle())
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
	err := c.Reroster(trusted)
	c.keepHead()
	return err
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

func bind(dir, headPath, freshPath string, g *genesis.Genesis, root follow.Trust, log *slog.Logger) (follow.Saved, *ledger.Ledger, error) {
	l, err := OpenLedger(dir, g)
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
	l, err = OpenLedger(dir, g)
	return follow.Saved{}, l, err
}

func OpenLedger(dir string, g *genesis.Genesis) (*ledger.Ledger, error) {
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

func snapshotOf(p *Params, g *genesis.Genesis, log *slog.Logger) (*Snapshot, error) {
	pinned, err := pinnedKeys(p.Anchors)
	if err != nil {
		return nil, err
	}
	urls := make([]string, len(p.Anchors))
	for i := range p.Anchors {
		urls[i] = p.Anchors[i].URL
	}
	return &Snapshot{Genesis: g, Pins: pinned, Now: p.Wall, URLs: urls, Options: anchortls.Options{Dial: p.Dial, IdleConns: 4, IdleTimeout: time.Minute},
		Timeout: time.Duration(p.Light.Timeout), MaxAnswer: p.Light.MaxAnswer, Trust: time.Duration(p.Light.TrustPeriod), Drift: time.Duration(p.Light.ClockDrift),
		Max: uint64(p.Light.MaxSnapshot), For: time.Duration(p.Light.SnapshotFor), Pause: time.Duration(p.Light.RetryPause), Longest: time.Duration(p.Light.RetryMax),
		Rounds: p.Light.BesideRounds, Term: RefusalTerm(time.Duration(p.Light.StrandedPause), time.Duration(p.Light.StrandedPauseMax)), Replace: replaceLedger, Waiting: p.Waiting, Log: log}, nil
}

var (
	replaceLedger = ledger.Replace
	ledgerAnchors = gate.Anchors
)

func dropHead(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return osfile.SyncDir(filepath.Dir(path))
}

func removeHead(path string, log *slog.Logger) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Warn("removing a trusted head left without a ledger", "err", err)
	}
}
