package member

import (
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
)

type Timing struct {
	Retry       time.Duration
	RetryMax    time.Duration
	Reintroduce time.Duration
	Stall       time.Duration
}

type peer struct {
	target   Target
	joined   bool
	at       netip.AddrPort
	cookie   intro.MAC
	joinedAt time.Time
	attempts int
	next     time.Time
	busy     bool
	sent     netip.AddrPort
	sentWith intro.MAC
}

type Joined struct {
	ID     op.KeyID
	At     netip.AddrPort
	Cookie intro.MAC
}

type Activity struct {
	WireGuard [32]byte
	Last      time.Time
}

type Book struct {
	timing Timing
	rand   io.Reader
	mu     sync.Mutex
	peers  []*peer
	gen    atomic.Uint64
	ends   atomic.Pointer[map[[32]byte]string]
}

func NewBook(t Timing, rand io.Reader) *Book {
	return &Book{timing: t, rand: rand}
}

func (b *Book) find(id *op.KeyID) int {
	return slices.IndexFunc(b.peers, func(p *peer) bool { return p.target.ID == *id })
}

func (b *Book) Set(targets []Target, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	kept := make([]*peer, 0, len(targets))
	changed := false
	for i := range targets {
		t := &targets[i]
		if j := b.find(&t.ID); j >= 0 {
			p := b.peers[j]
			if p.target.WireGuard != t.WireGuard {
				changed = changed || p.joined
				p.joined, p.attempts, p.next = false, 0, now
			}
			p.target = *t
			kept = append(kept, p)
			continue
		}
		kept = append(kept, &peer{target: *t, next: now})
	}
	for _, p := range b.peers {
		if p.joined && !slices.Contains(kept, p) {
			changed = true
		}
	}
	b.peers = kept
	if changed {
		b.publish()
	}
}

func (b *Book) Due(now time.Time, acts []Activity, limit int) []Target {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Target
	for _, p := range b.peers {
		if len(out) == limit || p.busy || len(p.target.Addrs) == 0 || !b.due(p, now, acts) {
			continue
		}
		p.busy = true
		out = append(out, p.target)
	}
	return out
}

func (b *Book) due(p *peer, now time.Time, acts []Activity) bool {
	if !p.joined || now.Sub(p.joinedAt) >= b.timing.Reintroduce {
		return !now.Before(p.next)
	}
	if now.Sub(p.joinedAt) < b.timing.Stall {
		return false
	}
	for i := range acts {
		if acts[i].WireGuard == p.target.WireGuard && now.Sub(acts[i].Last) < b.timing.Stall {
			return false
		}
	}
	return !now.Before(p.next)
}

func (b *Book) Done(id op.KeyID, at netip.AddrPort, cookie intro.MAC, err error, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	i := b.find(&id)
	if i < 0 {
		return false
	}
	p := b.peers[i]
	p.busy = false
	if err != nil {
		if at.IsValid() {
			p.sent, p.sentWith = at, cookie
		}
		p.attempts++
		p.next = now.Add(b.backoff(p.attempts))
		return false
	}
	moved := !p.joined || p.at != at
	p.joined, p.at, p.cookie, p.joinedAt, p.attempts, p.next = true, at, cookie, now, 0, now
	if moved {
		b.publish()
	}
	return moved
}

func (b *Book) backoff(attempts int) time.Duration {
	d := b.timing.Retry
	for i := 1; i < attempts && d < b.timing.RetryMax; i++ {
		d *= 2
	}
	d = min(d, b.timing.RetryMax)
	var r [8]byte
	if _, err := io.ReadFull(b.rand, r[:]); err != nil {
		return d
	}
	half := d / 2
	return half + time.Duration(binary.LittleEndian.Uint64(r[:])%uint64(half+1))
}

func (b *Book) publish() {
	m := make(map[[32]byte]string, len(b.peers))
	for _, p := range b.peers {
		if p.joined {
			m[p.target.WireGuard] = p.at.String()
		}
	}
	b.ends.Store(&m)
	b.gen.Add(1)
}

func (b *Book) Generation() uint64 { return b.gen.Load() }

func (b *Book) Endpoint(key *[32]byte) (string, bool) {
	m := b.ends.Load()
	if m == nil {
		return "", false
	}
	a, ok := (*m)[*key]
	return a, ok
}

func (b *Book) Leaving() []Joined {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Joined
	for _, p := range b.peers {
		switch {
		case p.joined:
			out = append(out, Joined{ID: p.target.ID, At: p.at, Cookie: p.cookie})
		case p.sent.IsValid():
			out = append(out, Joined{ID: p.target.ID, At: p.sent, Cookie: p.sentWith})
		}
	}
	return out
}

func (b *Book) Joined() []Joined {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []Joined
	for _, p := range b.peers {
		if p.joined {
			out = append(out, Joined{ID: p.target.ID, At: p.at, Cookie: p.cookie})
		}
	}
	return out
}

func (b *Book) Restrict(c *dataplane.Config) *dataplane.Config {
	m := b.ends.Load()
	n := *c
	n.Peers = make([]dataplane.Peer, 0, len(c.Peers))
	for _, p := range c.Peers {
		if m != nil {
			if _, ok := (*m)[p.WireGuard]; ok {
				n.Peers = append(n.Peers, p)
			}
		}
	}
	n.Members = nil
	n.Index()
	return &n
}
