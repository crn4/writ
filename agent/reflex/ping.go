package reflex

import (
	"context"
	"crypto/rand"
	"net/netip"
	"sync"
	"time"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/probe"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
)

type Peers struct {
	Self    op.KeyID
	ChainID []byte
	Keys    map[op.KeyID]sig.PublicKey
	Window  time.Duration
	Now     func() time.Time
}

type bucket struct {
	mu     sync.Mutex
	rate   float64
	tokens float64
	last   time.Time
}

type pongs struct {
	bucket
	msg []byte
}

func (b *Bind) SetPeers(p *Peers) { b.peers.Store(p) }

func (b *Bind) SetPongRate(rate float64) {
	b.pong.mu.Lock()
	b.pong.rate, b.pong.tokens = rate, rate
	b.pong.mu.Unlock()
}

func (p *bucket) take(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokens = min(p.rate, p.tokens+now.Sub(p.last).Seconds()*p.rate)
	p.last = now
	if p.tokens < 1 {
		return false
	}
	p.tokens--
	return true
}

func (b *Bind) pinged(m []byte, ep conn.Endpoint) {
	peers := b.peers.Load()
	ping, ok := probe.ParsePing(m)
	if peers == nil || !ok || ping.To != peers.Self {
		return
	}
	if d := peers.Now().Sub(time.Unix(int64(min(ping.Time, 1<<62)), 0)); d > peers.Window || d < -peers.Window {
		return
	}
	k, ok := peers.Keys[ping.From]
	if !ok || !b.pong.take(time.Now()) {
		return
	}
	b.pong.mu.Lock()
	valid := ping.Verify(&k, peers.ChainID, b.pong.msg)
	b.pong.mu.Unlock()
	if valid {
		b.Bind.Send([][]byte{probe.AppendPong(nil, &ping.Nonce)}, ep)
	}
}

func (b *Bind) Ping(ctx context.Context, addrs []netip.AddrPort, ping func(probe.Nonce) ([]byte, error)) (netip.AddrPort, bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	found := make(chan netip.AddrPort, len(addrs))
	var wg sync.WaitGroup
	for _, a := range addrs {
		var n probe.Nonce
		if _, err := rand.Read(n[:]); err != nil {
			return netip.AddrPort{}, false
		}
		msg, err := ping(n)
		if err != nil {
			return netip.AddrPort{}, false
		}
		wg.Go(func() {
			if _, err := b.ask(ctx, a, msg, func(m []byte) bool { got, ok := probe.ParsePong(m); return ok && got == n }); err == nil {
				found <- a
			}
		})
	}
	go func() {
		wg.Wait()
		close(found)
	}()
	a, ok := <-found
	return a, ok
}
