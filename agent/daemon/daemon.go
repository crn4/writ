package daemon

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
)

var (
	ErrConfig      = errors.New("daemon: invalid config")
	ErrNotEnrolled = errors.New("daemon: the node is not enrolled")
)

type Follower interface {
	Step(ctx context.Context) (bool, error)
}

type Chain interface {
	Follower
	Gate
}

type Gate interface {
	Due(applied uint64) bool
	Fresh() bool
	Round(ctx context.Context, anchors []fresh.Anchor, height func() uint64) (bool, error)
}

type Tunnel[V any] interface {
	Apply(v V) (int, error)
	Stale()
}

type Sweeper interface {
	Sweep()
}

type Admitter interface {
	Ready() <-chan struct{}
	Admit()
	Clear()
}

type Source[V any] interface {
	Height() uint64
	Anchors() ([]fresh.Anchor, error)
	Generation() uint64
	Plan() (V, error)
}

type Status struct {
	Height uint64
	Fresh  bool
	Up     bool
	Peers  int
	Err    string
	Code   string
}

type Config struct {
	Tick  time.Duration
	Sweep time.Duration
	Step  time.Duration
}

type Daemon[V any] struct {
	cfg    Config
	src    Source[V]
	f      Follower
	g      Gate
	t      Tunnel[V]
	sw     Sweeper
	adm    Admitter
	log    *slog.Logger
	seen   bool
	gen    uint64
	up     bool
	live   atomic.Bool
	drop   atomic.Bool
	peers  int
	errs   [2]error
	status atomic.Pointer[Status]
	calls  chan func()
	wake   chan struct{}
}

func New[V any](cfg Config, src Source[V], ch Chain, t Tunnel[V], sw Sweeper, log *slog.Logger) (*Daemon[V], error) {
	if cfg.Tick <= 0 || cfg.Sweep <= 0 || cfg.Step <= 0 || src == nil || ch == nil || t == nil || sw == nil || log == nil {
		return nil, ErrConfig
	}
	t.Stale()
	d := &Daemon[V]{cfg: cfg, src: src, f: ch, g: ch, t: t, sw: sw, log: log, calls: make(chan func()), wake: make(chan struct{}, 1)}
	d.status.Store(&Status{})
	return d, nil
}

func (d *Daemon[V]) Status() Status { return *d.status.Load() }

func (d *Daemon[V]) SetAdmitter(a Admitter) { d.adm = a }

func (d *Daemon[V]) Wake() {
	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *Daemon[V]) Do(ctx context.Context, f func()) error {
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

func (d *Daemon[V]) Run(ctx context.Context) error {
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
	var ready <-chan struct{}
	if d.adm != nil {
		ready = d.adm.Ready()
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ready:
			if err := d.Admitted(); err != nil {
				return err
			}
		case <-sweep.C:
			d.sw.Sweep()
		case f := <-d.calls:
			f()
		case <-d.wake:
			if err := d.Tick(ctx); err != nil {
				return err
			}
		case <-tick.C:
			if err := d.Tick(ctx); err != nil {
				return err
			}
		}
	}
}

func (d *Daemon[V]) watch(ctx context.Context, done chan struct{}) {
	defer close(done)
	t := time.NewTicker(d.cfg.Tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			d.Lapse()
		}
	}
}

func (d *Daemon[V]) Lapse() {
	if d.live.Load() && !d.g.Fresh() {
		d.t.Stale()
		d.live.Store(false)
		d.drop.Store(true)
		d.log.Info("tunnel down by the watchdog")
	}
}

func (d *Daemon[V]) Tick(ctx context.Context) error {
	err := d.tick(ctx)
	d.report()
	return err
}

func (d *Daemon[V]) report() {
	st := &Status{Height: d.src.Height(), Fresh: d.g.Fresh(), Up: d.up}
	if d.up {
		st.Peers = d.peers
	}
	if err := errors.Join(d.errs[:]...); err != nil {
		st.Err, st.Code = err.Error(), follow.Code(err)
	}
	d.status.Store(st)
}

func (d *Daemon[V]) Admitted() error {
	if !d.g.Fresh() {
		return nil
	}
	d.adm.Admit()
	err := d.install()
	d.report()
	return err
}

func (d *Daemon[V]) tick(ctx context.Context) error {
	if d.drop.Swap(false) {
		d.t.Stale()
		d.clear()
		d.live.Store(false)
		d.up, d.seen = false, false
	}
	if err := ctx.Err(); err != nil {
		return d.fail(err)
	}
	if d.adm != nil && d.g.Fresh() {
		d.adm.Admit()
	}
	caught := false
	for {
		if !d.g.Fresh() {
			d.down()
		}
		ok, err := d.step(ctx)
		d.errs[0] = err
		if follow.Fatal(err) {
			return d.fail(err)
		}
		if err != nil {
			d.log.Warn("follow", "err", err)
		}
		if !ok || err != nil {
			caught = !ok && err == nil
			break
		}
	}
	applied := uint64(0)
	if caught {
		applied = d.src.Height()
	}
	if d.g.Due(applied) {
		anchors, err := d.src.Anchors()
		if err != nil {
			return d.fail(err)
		}
		_, err = d.g.Round(ctx, anchors, d.src.Height)
		if d.errs[1] = err; err != nil {
			d.log.Warn("freshness round", "err", err)
		}
	}
	if !d.g.Fresh() {
		d.down()
		return nil
	}
	return d.install()
}

func (d *Daemon[V]) install() error {
	gen := d.src.Generation()
	if d.seen && gen == d.gen {
		return nil
	}
	d.seen, d.gen = true, gen
	v, err := d.src.Plan()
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
	n, err := d.t.Apply(v)
	if err != nil {
		return d.fail(err)
	}
	if !d.up {
		d.log.Info("tunnel up", "peers", n)
	}
	d.up, d.peers = true, n
	d.live.Store(true)
	return nil
}

func (d *Daemon[V]) step(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, d.cfg.Step)
	defer cancel()
	return d.f.Step(ctx)
}

func (d *Daemon[V]) fail(err error) error {
	if d.up || d.live.Load() {
		d.log.Warn("tunnel down", "err", err)
	}
	d.t.Stale()
	d.clear()
	d.live.Store(false)
	d.up, d.seen = false, false
	return err
}

func (d *Daemon[V]) clear() {
	if d.adm != nil {
		d.adm.Clear()
	}
}

func (d *Daemon[V]) stale() {
	d.clear()
	if d.up {
		d.t.Stale()
		d.live.Store(false)
		d.up = false
	}
}

func (d *Daemon[V]) down() {
	if d.up {
		d.log.Info("tunnel down")
	}
	d.stale()
	d.seen = false
}
