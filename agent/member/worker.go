package member

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/op"
)

var ErrConfig = errors.New("member: invalid config")

type Anchor interface {
	MemberQuery(ctx context.Context, query []byte) ([]byte, error)
}

type Snapshot struct {
	Fresh   bool
	Ended   error
	Height  uint64
	Hash    [32]byte
	Targets []Target
}

type Config struct {
	Handshake    Handshake
	Timing       Timing
	Tick         time.Duration
	Timeout      time.Duration
	Directory    time.Duration
	LeaveTimeout time.Duration
	Parallel     int
	MaxTargets   int
	Usable       func(netip.AddrPort) bool
	Anchors      []Anchor
	Now          func() time.Time
	Wall         func() time.Time
	Snapshot     func(ctx context.Context) (Snapshot, bool, error)
	Activity     func(dst []Activity) []Activity
	SetEndpoint  func(key *[32]byte, addr string) error
	Wake         func()
	Log          *slog.Logger
}

func (c *Config) valid() bool {
	h := &c.Handshake
	t := &c.Timing
	return h.Delegation != nil && h.Key != nil && h.Net != nil && h.Rand != nil && len(h.ChainID) > 0 && t.Retry > 0 && t.RetryMax >= t.Retry &&
		t.Reintroduce > 0 && t.Stall > 0 && c.Tick > 0 && c.Timeout > 0 && c.Directory > 0 && c.LeaveTimeout > 0 && c.Parallel > 0 &&
		c.MaxTargets > 0 && c.Usable != nil && len(c.Anchors) > 0 && c.Now != nil && c.Wall != nil && c.Snapshot != nil && c.Activity != nil &&
		c.SetEndpoint != nil && c.Wake != nil && c.Log != nil
}

type Worker struct {
	cfg     Config
	book    *Book
	addrs   map[op.KeyID]seen
	cursor  int
	asked   time.Time
	misses  int
	seq     uint64
	acts    []Activity
	slots   chan struct{}
	wg      sync.WaitGroup
	anchors atomic.Pointer[[]Anchor]
}

type seen struct {
	seq   uint64
	addrs []netip.AddrPort
}

func NewWorker(cfg Config, book *Book) (*Worker, error) {
	if !cfg.valid() || book == nil {
		return nil, ErrConfig
	}
	w := &Worker{cfg: cfg, book: book, addrs: map[op.KeyID]seen{}, slots: make(chan struct{}, cfg.Parallel)}
	w.SetAnchors(cfg.Anchors)
	return w, nil
}

func (w *Worker) SetAnchors(anchors []Anchor) {
	if len(anchors) == 0 {
		return
	}
	a := slices.Clone(anchors)
	w.anchors.Store(&a)
}

func (w *Worker) Expired() bool {
	na := w.cfg.Handshake.Delegation.NotAfter
	return uint64(max(w.cfg.Now().Unix(), 0)) >= na || uint64(max(w.cfg.Wall().Unix(), 0)) >= na
}

func (w *Worker) Run(ctx context.Context) error {
	tick := time.NewTicker(w.cfg.Tick)
	defer tick.Stop()
	jobs, stop := context.WithCancel(ctx)
	defer stop()
	var err, cause error
	for err == nil && !w.Expired() {
		if cause = w.round(jobs); cause != nil {
			err = fmt.Errorf("%w: %w", ErrEnded, cause)
			break
		}
		select {
		case <-ctx.Done():
			err = ctx.Err()
		case <-tick.C:
		}
	}
	stop()
	w.wg.Wait()
	w.leave()
	switch {
	case cause != nil:
		w.cfg.Log.Warn("the delegation can never work again; left the pool's nodes", "cause", cause.Error())
	case err == nil:
		w.cfg.Log.Info("the delegation expired; left the pool's nodes")
	}
	return err
}

func (w *Worker) round(ctx context.Context) error {
	snap, ok, err := w.cfg.Snapshot(ctx)
	if err != nil {
		w.cfg.Log.Warn("pool member", "err", err)
	}
	if snap.Fresh && snap.Ended != nil {
		return snap.Ended
	}
	if !ok {
		return nil
	}
	now := w.cfg.Wall()
	if w.queryDue(now, snap.Targets) {
		w.query(ctx, &snap, now)
	}
	targets := make([]Target, 0, len(snap.Targets))
	for _, t := range snap.Targets {
		t.Addrs = w.addrs[t.ID].addrs
		targets = append(targets, t)
	}
	maps.DeleteFunc(w.addrs, func(id op.KeyID, _ seen) bool {
		return !slices.ContainsFunc(targets, func(t Target) bool { return t.ID == id })
	})
	w.book.Set(targets, now)
	w.acts = w.cfg.Activity(w.acts[:0])
	for _, t := range w.book.Due(now, w.acts, cap(w.slots)-len(w.slots)) {
		w.slots <- struct{}{}
		w.wg.Go(func() {
			defer func() { <-w.slots }()
			w.join(ctx, t)
		})
	}
	return nil
}

func (w *Worker) join(ctx context.Context, t Target) {
	jctx, cancel := context.WithTimeout(ctx, w.cfg.Timeout)
	at, cookie, err := w.cfg.Handshake.Join(jctx, &t)
	cancel()
	if err != nil {
		w.cfg.Log.Debug("pool member introduction", "node", hex.EncodeToString(t.ID[:]), "err", err)
	}
	if w.book.Done(t.ID, at, cookie, err, w.cfg.Wall()) {
		if err := w.cfg.SetEndpoint(&t.WireGuard, at.String()); err != nil {
			w.cfg.Log.Warn("pool member endpoint", "err", err)
		}
		w.cfg.Log.Info("joined a node", "node", hex.EncodeToString(t.ID[:]), "endpoint", at.String())
		w.cfg.Wake()
	}
}

func (w *Worker) queryDue(now time.Time, targets []Target) bool {
	if len(targets) == 0 {
		return false
	}
	wait := w.cfg.Directory
	if w.missing(targets) > 0 {
		wait = min(w.cfg.Directory, w.cfg.Timing.Retry<<min(w.misses, 16))
	}
	return w.asked.IsZero() || now.Sub(w.asked) >= wait
}

func (w *Worker) missing(targets []Target) int {
	n := 0
	for _, t := range targets {
		if len(w.addrs[t.ID].addrs) == 0 {
			n++
		}
	}
	return n
}

func (w *Worker) query(ctx context.Context, snap *Snapshot, now time.Time) {
	w.asked = now
	before := w.missing(snap.Targets)
	defer func() {
		if after := w.missing(snap.Targets); after == 0 || after < before {
			w.misses = 0
		} else {
			w.misses++
		}
	}()
	w.seq = max(w.seq+1, uint64(max(now.UnixNano(), 0)))
	n := min(len(snap.Targets), w.cfg.MaxTargets)
	q := endpoint.MemberQuery{Delegation: *w.cfg.Handshake.Delegation, Seq: w.seq, Height: snap.Height, HeaderHash: snap.Hash, Targets: make([]op.KeyID, n)}
	for i := range n {
		q.Targets[i] = snap.Targets[(w.cursor+i)%len(snap.Targets)].ID
	}
	w.cursor = (w.cursor + n) % len(snap.Targets)
	h := &w.cfg.Handshake
	if err := q.Sign(h.Key, h.ChainID, rand.Reader); err != nil {
		w.cfg.Log.Warn("pool member directory", "err", err)
		return
	}
	body := q.Append(nil)
	ctx, cancel := context.WithTimeout(ctx, w.cfg.Timeout)
	defer cancel()
	anchors := *w.anchors.Load()
	answers := make([][]byte, len(anchors))
	var wg sync.WaitGroup
	for i, a := range anchors {
		wg.Go(func() {
			b, err := a.MemberQuery(ctx, body)
			if err != nil {
				w.cfg.Log.Debug("pool member directory", "anchor", i, "err", err)
				return
			}
			answers[i] = b
		})
	}
	wg.Wait()
	for _, b := range answers {
		if b == nil {
			continue
		}
		rs, err := endpoint.DecodeAnswer(b, len(q.Targets))
		if err != nil {
			continue
		}
		for i := range rs {
			w.consider(snap, &rs[i])
		}
	}
}

func (w *Worker) consider(snap *Snapshot, r *endpoint.Record) {
	id := r.Node.ID()
	for i := range snap.Targets {
		t := &snap.Targets[i]
		if t.ID != id {
			continue
		}
		if old, ok := w.addrs[id]; ok && r.Seq <= old.seq || !r.Verify(&t.Key, w.cfg.Handshake.ChainID, nil) {
			return
		}
		var addrs []netip.AddrPort
		for _, a := range r.Addrs() {
			if w.cfg.Usable(a) {
				addrs = append(addrs, a)
			}
		}
		if len(addrs) > 0 {
			w.addrs[id] = seen{seq: r.Seq, addrs: addrs}
		}
		return
	}
}

func (w *Worker) leave() {
	joined := w.book.Leaving()
	ctx, cancel := context.WithTimeout(context.Background(), w.cfg.LeaveTimeout)
	defer cancel()
	var wg sync.WaitGroup
	for _, j := range joined {
		wg.Go(func() {
			if err := w.cfg.Handshake.Leave(ctx, j.At, j.Cookie); err != nil {
				w.cfg.Log.Warn("pool member leave", "node", hex.EncodeToString(j.ID[:]), "err", err)
			}
		})
	}
	wg.Wait()
	if len(joined) > 0 {
		w.cfg.Log.Info("left the pool's nodes", "nodes", len(joined))
	}
}
