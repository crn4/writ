package run

import (
	"context"
	"crypto/rand"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"github.com/crn4/writ/relay"
)

type registration struct {
	via   netip.AddrPort
	retry backoff
	next  time.Time
	busy  bool
}

type registrar struct {
	gap, max time.Duration
	list     []registration
}

func (r *registrar) index(via netip.AddrPort) int {
	for i := range r.list {
		if r.list[i].via == via {
			return i
		}
	}
	return -1
}

func (r *registrar) round(relays []netip.AddrPort, now time.Time) []netip.AddrPort {
	list := make([]registration, 0, len(relays))
	for _, via := range relays {
		g := registration{via: via, retry: backoff{base: r.gap, max: r.max}}
		if i := r.index(via); i >= 0 {
			g = r.list[i]
		}
		g.next = now
		list = append(list, g)
	}
	r.list = list
	return r.due(now)
}

func (r *registrar) due(now time.Time) []netip.AddrPort {
	var out []netip.AddrPort
	for i := range r.list {
		g := &r.list[i]
		if !g.busy && !g.next.IsZero() && !now.Before(g.next) {
			g.busy = true
			out = append(out, g.via)
		}
	}
	return out
}

func (r *registrar) done(via netip.AddrPort, acked bool, now time.Time) {
	i := r.index(via)
	if i < 0 {
		return
	}
	g := &r.list[i]
	g.busy = false
	if acked {
		g.retry.reset()
		g.next = time.Time{}
		return
	}
	g.next = now.Add(g.retry.next())
}

func (r *registrar) wake() (time.Time, bool) {
	var at time.Time
	for i := range r.list {
		if g := &r.list[i]; !g.busy && !g.next.IsZero() && (at.IsZero() || g.next.Before(at)) {
			at = g.next
		}
	}
	return at, !at.IsZero()
}

func offer(ch chan []netip.AddrPort, relays []netip.AddrPort) {
	select {
	case <-ch:
	default:
	}
	ch <- relays
}

type registered struct {
	via netip.AddrPort
	err error
}

type registering struct {
	gap, max, timeout time.Duration
	register          func(ctx context.Context, via netip.AddrPort) error
	log               *slog.Logger
}

func (a *Agent) registering() registering {
	sign := relay.Signer(a.keys.NodePublic(), &a.keys.Node, a.chainID, rand.Reader)
	return registering{gap: time.Duration(a.cfg.Endpoints.Gap), max: time.Duration(a.cfg.Endpoints.Interval), timeout: time.Duration(a.cfg.Endpoints.Timeout),
		register: func(ctx context.Context, via netip.AddrPort) error { return a.bind.Register(ctx, via, sign) }, log: a.log}
}

func (g registering) run(ctx context.Context, rounds <-chan []netip.AddrPort, wg *sync.WaitGroup) {
	r := registrar{gap: g.gap, max: g.max}
	results := make(chan registered)
	wake := time.NewTimer(time.Hour)
	wake.Stop()
	defer wake.Stop()
	start := func(vias []netip.AddrPort) {
		for _, via := range vias {
			wg.Go(func() {
				c, cancel := context.WithTimeout(ctx, g.timeout)
				err := g.register(c, via)
				cancel()
				select {
				case results <- registered{via: via, err: err}:
				case <-ctx.Done():
				}
			})
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case relays := <-rounds:
			start(r.round(relays, time.Now()))
		case res := <-results:
			if res.err != nil {
				g.log.Debug("relay registration", "relay", res.via.String(), "err", res.err)
			}
			r.done(res.via, res.err == nil, time.Now())
		case <-wake.C:
			start(r.due(time.Now()))
		}
		wake.Stop()
		if at, ok := r.wake(); ok {
			wake.Reset(max(time.Until(at), 0))
		}
	}
}
