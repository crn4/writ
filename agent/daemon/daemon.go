package daemon

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/fresh"
)

var (
	ErrConfig      = errors.New("daemon: invalid config")
	ErrNotEnrolled = errors.New("daemon: the node is not enrolled")
)

type Follower interface {
	Step(ctx context.Context) (bool, error)
}

type Gate interface {
	Due() bool
	Fresh() bool
	Round(ctx context.Context, anchors []fresh.Anchor, applied uint64) (bool, error)
}

type Tunnel interface {
	Apply(c *dataplane.Config, p filter.Policy) error
	Stale()
}

type Sweeper interface {
	Sweep()
}

type Source interface {
	Height() uint64
	Anchors() ([]fresh.Anchor, error)
	Generation() uint64
	Plan() (*dataplane.Config, filter.Policy, error)
}

type Status struct {
	Height uint64
	Fresh  bool
	Up     bool
	Peers  int
}

type Config struct {
	Tick  time.Duration
	Sweep time.Duration
	Step  time.Duration
}

type Daemon struct {
	cfg    Config
	src    Source
	f      Follower
	g      Gate
	t      Tunnel
	sw     Sweeper
	log    *slog.Logger
	seen   bool
	gen    uint64
	up     bool
	live   atomic.Bool
	drop   atomic.Bool
	peers  int
	status atomic.Pointer[Status]
	calls  chan func()
}

func New(cfg Config, src Source, f Follower, g Gate, t Tunnel, sw Sweeper, log *slog.Logger) (*Daemon, error) {
	if cfg.Tick <= 0 || cfg.Sweep <= 0 || cfg.Step <= 0 || src == nil || f == nil || g == nil || t == nil || sw == nil || log == nil {
		return nil, ErrConfig
	}
	t.Stale()
	d := &Daemon{cfg: cfg, src: src, f: f, g: g, t: t, sw: sw, log: log, calls: make(chan func())}
	d.status.Store(&Status{})
	return d, nil
}

func (d *Daemon) Status() Status { return *d.status.Load() }

func (d *Daemon) Do(ctx context.Context, f func()) error {
	done := make(chan struct{})
	select {
	case d.calls <- func() { f(); close(done) }:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *Daemon) Run(ctx context.Context) error {
	tick, sweep := time.NewTicker(d.cfg.Tick), time.NewTicker(d.cfg.Sweep)
	defer tick.Stop()
	defer sweep.Stop()
	defer d.down()
	wctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go d.watch(wctx, done)
	defer func() {
		cancel()
		<-done
	}()
	if err := d.Tick(ctx); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-sweep.C:
			d.sw.Sweep()
		case f := <-d.calls:
			f()
		case <-tick.C:
			if err := d.Tick(ctx); err != nil {
				return err
			}
		}
	}
}

func (d *Daemon) watch(ctx context.Context, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(d.cfg.Tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if d.live.Load() && !d.g.Fresh() {
				d.t.Stale()
				d.live.Store(false)
				d.drop.Store(true)
				d.log.Info("tunnel down by the watchdog")
			}
		}
	}
}

func (d *Daemon) Tick(ctx context.Context) error {
	err := d.tick(ctx)
	st := &Status{Height: d.src.Height(), Fresh: d.g.Fresh(), Up: d.up}
	if d.up {
		st.Peers = d.peers
	}
	d.status.Store(st)
	return err
}

func (d *Daemon) tick(ctx context.Context) error {
	if d.drop.Swap(false) {
		d.t.Stale()
		d.live.Store(false)
		d.up, d.seen = false, false
	}
	if err := ctx.Err(); err != nil {
		return d.fail(err)
	}
	for {
		if !d.g.Fresh() {
			d.down()
		}
		ok, err := d.step(ctx)
		if follow.Fatal(err) {
			return d.fail(err)
		}
		if err != nil {
			d.log.Warn("follow", "err", err)
		}
		if !ok || err != nil {
			break
		}
	}
	if d.g.Due() {
		anchors, err := d.src.Anchors()
		if err != nil {
			return d.fail(err)
		}
		if _, err := d.g.Round(ctx, anchors, d.src.Height()); err != nil {
			d.log.Warn("freshness round", "err", err)
		}
	}
	if !d.g.Fresh() {
		d.down()
		return nil
	}
	gen := d.src.Generation()
	if d.seen && gen == d.gen {
		return nil
	}
	d.seen, d.gen = true, gen
	c, p, err := d.src.Plan()
	if errors.Is(err, ErrNotEnrolled) || errors.Is(err, dataplane.ErrNotInForce) {
		if d.up {
			d.log.Info("out of the data plane", "err", err)
		}
		d.stale()
		return nil
	}
	if err != nil {
		return d.fail(err)
	}
	if err := d.t.Apply(c, p); err != nil {
		return d.fail(err)
	}
	if !d.up {
		d.log.Info("tunnel up", "peers", len(c.Peers))
	}
	d.up, d.peers = true, len(c.Peers)
	d.live.Store(true)
	return nil
}

func (d *Daemon) step(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, d.cfg.Step)
	defer cancel()
	return d.f.Step(ctx)
}

func (d *Daemon) fail(err error) error {
	if d.up || d.live.Load() {
		d.log.Warn("tunnel down", "err", err)
	}
	d.t.Stale()
	d.live.Store(false)
	d.up, d.seen = false, false
	return err
}

func (d *Daemon) stale() {
	if d.up {
		d.t.Stale()
		d.live.Store(false)
		d.up = false
	}
}

func (d *Daemon) down() {
	if d.up {
		d.log.Info("tunnel down")
	}
	d.stale()
	d.seen = false
}
