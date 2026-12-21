package mobile

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"time"

	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/sig"
)

const serverAnswer = 4 << 10

type serverAt struct {
	at     string
	anchor bool
}

type lookedAt struct{ at int64 }

func serverAnchors(r *roster.Roster, client *http.Client) []reach.Anchor {
	anchors := make([]reach.Anchor, len(r.Entries))
	for i := range r.Entries {
		anchors[i] = reach.NewHTTP(r.Entries[i].URL, client, serverAnswer)
	}
	return anchors
}

func (c *Core) serverConfig(r *roster.Roster) reach.Config {
	s := &c.set
	anchors := serverAnchors(r, c.HTTP)
	return reach.Config{ChainID: c.net.ChainID(), Key: c.signer, Timeout: time.Duration(s.Freshness.Timeout), MaxTargets: 1,
		Switch: time.Duration(s.ServerSwitch), Session: time.Duration(s.ServerSession), Hold: time.Duration(s.ServerLookup),
		Anchors: anchors, Book: &reach.Book{}, Set: c.setServers, Routable: routable, Log: c.log,
		Policy: reach.Policy{Loopback: s.EndpointLoopback, Public: true, Network: c.net.Genesis.Params.NetworkPrefix}}
}

func routable(to netip.AddrPort) bool { return reach.Routable(&net.Dialer{}, to) }

func (c *Core) setServers(ts []reach.Target, _ []time.Time) error {
	var errs []error
	for i := range ts {
		errs = append(errs, c.setServer(&ts[i].WireGuard, ts[i].Addr))
	}
	return errors.Join(errs...)
}

func (c *Core) setServer(wg *[32]byte, target string) error {
	c.applied.Lock()
	defer c.applied.Unlock()
	prev := c.ends.server()
	c.ends.at.Store(&serverAt{at: target, anchor: target != c.net.Endpoint.String()})
	if target == prev {
		return nil
	}
	c.log.Info("server endpoint", "endpoint", target, "was", prev)
	if k := c.ends.key.Load(); k != nil && *k == *wg {
		return c.tun.SetEndpoint(wg, target)
	}
	return nil
}

func (c *Core) serverSnapshot() (reach.Snapshot, bool) {
	h, k := c.head.Load(), c.ends.key.Load()
	if h == nil || h.Height <= 0 || k == nil || !c.installed.Load() {
		return reach.Snapshot{}, false
	}
	pub, err := sig.ParsePublicKey(c.net.Server.Alg, c.net.Server.Bytes)
	if err != nil {
		return reach.Snapshot{}, false
	}
	return reach.Snapshot{Self: c.node, Height: uint64(h.Height), Hash: h.Hash, Peers: []reach.Peer{{ID: c.net.Server.ID(), Key: pub, WireGuard: *k, Known: c.net.Endpoint}}}, true
}

type lookups struct {
	every, retry time.Duration
	looked, next time.Time
	wait         time.Duration
	failed       bool
}

func (l *lookups) due(now time.Time, silent, again bool) bool {
	if again {
		l.next, l.wait = time.Time{}, 0
	}
	return (l.looked.IsZero() || now.Sub(l.looked) >= l.every || silent || again || l.failed) && !now.Before(l.next)
}

func (l *lookups) done(now time.Time, ok, silent bool) {
	l.failed = !ok
	if ok {
		l.looked = now
	}
	if ok && !silent {
		l.wait = 0
	} else {
		l.wait = min(max(2*l.wait, l.retry), l.every)
	}
	l.next = now.Add(l.wait)
}

func serverSilent(st *tunnel.Stat, tx uint64, now time.Time, session time.Duration) bool {
	return st.Tx > tx && (st.Last.IsZero() || now.Sub(st.Last) >= session)
}

func (c *Core) servers(ctx context.Context, w *reach.Worker) {
	defer close(c.served)
	s := &c.set
	t := time.NewTicker(time.Duration(s.ServerCheck))
	defer t.Stop()
	l := lookups{every: time.Duration(s.ServerLookup), retry: time.Duration(s.RoundRetry)}
	var tx uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		snap, ok := c.serverSnapshot()
		if !ok {
			continue
		}
		raw, _ := c.tun.Stats(nil)
		i := slices.IndexFunc(raw, func(st tunnel.Stat) bool { return st.WireGuard == snap.Peers[0].WireGuard })
		now := time.Now()
		silent := false
		if i >= 0 {
			silent = serverSilent(&raw[i], tx, now, time.Duration(s.ServerSession))
			tx = raw[i].Tx
		}
		again := c.reround.Swap(false)
		if again {
			w.Unpark()
		}
		if l.due(now, silent, again) {
			err := w.Round(ctx, &snap, &reach.Local{})
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				c.log.Warn("server endpoint", "err", err)
			}
			l.done(now, err == nil, silent)
			if err == nil {
				c.looked.Store(&lookedAt{at: now.Unix()})
			}
		}
		if i >= 0 {
			w.Rotate(&snap, []reach.Stat{{WireGuard: raw[i].WireGuard, Last: raw[i].Last, Tx: raw[i].Tx}})
		}
	}
}
