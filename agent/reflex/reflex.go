package reflex

import (
	"context"
	"crypto/rand"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/probe"
	"github.com/crn4/writ/relay"
	"golang.zx2c4.com/wireguard/conn"
)

type pending struct {
	nonce  probe.Nonce
	anchor netip.AddrPort
	got    netip.AddrPort
}

type Bind struct {
	conn.Bind
	max        int
	relays     atomic.Pointer[map[relayKey]*relayEndpoint]
	peers      atomic.Pointer[Peers]
	admit      atomic.Pointer[admission]
	pong       pongs
	made       sync.Mutex
	pool       sync.Pool
	exchanging atomic.Int32
	xmu        sync.Mutex
	exchanges  []*exchange
	probing    sync.Mutex
	waiting    atomic.Bool
	mu         sync.Mutex
	pending    []pending
	left       int
	done       chan struct{}
}

func PacketSize(mtu int) int { return (mtu+15)/16*16 + 32 }

func NewBind(b conn.Bind, maxPacket int) *Bind {
	nb := &Bind{Bind: b, max: maxPacket}
	nb.pool.New = func() any { return &batch{} }
	nb.pong.msg = make([]byte, 0, 256)
	return nb
}

func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actual, err := b.Bind.Open(port)
	for i, f := range fns {
		fns[i] = b.wrap(f)
	}
	return fns, actual, err
}

func (b *Bind) wrap(f conn.ReceiveFunc) conn.ReceiveFunc {
	return func(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, err := f(bufs, sizes, eps)
		j := 0
		for i := range n {
			m := bufs[i][:sizes[i]]
			switch {
			case len(m) > 0 && m[0] >= 1 && m[0] <= 4:
			case relay.IsData(m):
				if !b.unwrap(bufs[i], &sizes[i], &eps[i]) {
					continue
				}
			default:
				b.control(m, eps[i])
				continue
			}
			if i != j {
				copy(bufs[j], bufs[i][:sizes[i]])
				sizes[j], eps[j] = sizes[i], eps[i]
			}
			j++
		}
		return j, err
	}
}

func (b *Bind) control(m []byte, ep conn.Endpoint) {
	switch {
	case probe.IsAnswer(m):
		if b.waiting.Load() {
			b.answer(m, ep)
		}
	case probe.IsPing(m):
		b.pinged(m, ep)
	case intro.Kind(m) != intro.None:
		b.introduction(m, ep)
	case probe.IsPong(m), len(m) == relay.Size:
		if b.exchanging.Load() > 0 {
			b.reply(m, ep)
		}
	}
}

func source(ep conn.Endpoint) netip.AddrPort {
	if e, ok := ep.(*conn.StdNetEndpoint); ok {
		return e.AddrPort
	}
	a, _ := netip.ParseAddrPort(ep.DstToString())
	return a
}

func unmap(a netip.AddrPort) netip.AddrPort {
	return netip.AddrPortFrom(a.Addr().Unmap(), a.Port())
}

func (b *Bind) answer(msg []byte, ep conn.Endpoint) {
	nonce, got, ok := probe.ParseAnswer(msg)
	if !ok {
		return
	}
	from := unmap(source(ep))
	b.mu.Lock()
	defer b.mu.Unlock()
	for i := range b.pending {
		p := &b.pending[i]
		if p.nonce == nonce && p.anchor == from && !p.got.IsValid() {
			p.got = got
			b.finish()
			return
		}
	}
}

func (b *Bind) finish() {
	if b.left--; b.left == 0 {
		close(b.done)
	}
}

func (b *Bind) Probe(ctx context.Context, anchors []netip.AddrPort) ([]netip.AddrPort, error) {
	if len(anchors) == 0 {
		return nil, nil
	}
	b.probing.Lock()
	defer b.probing.Unlock()
	ps := make([]pending, len(anchors))
	for i, a := range anchors {
		ps[i].anchor = unmap(a)
		if _, err := rand.Read(ps[i].nonce[:]); err != nil {
			return nil, err
		}
	}
	done := make(chan struct{})
	b.mu.Lock()
	b.pending, b.left, b.done = ps, len(ps), done
	b.mu.Unlock()
	b.waiting.Store(true)
	defer func() {
		b.waiting.Store(false)
		b.mu.Lock()
		b.pending, b.left, b.done = nil, 0, nil
		b.mu.Unlock()
	}()
	var errs error
	for i := range ps {
		ep, err := b.Bind.ParseEndpoint(ps[i].anchor.String())
		if err == nil {
			err = b.Bind.Send([][]byte{probe.AppendRequest(nil, &ps[i].nonce)}, ep)
		}
		if err != nil {
			if errs == nil {
				errs = err
			}
			b.mu.Lock()
			b.finish()
			b.mu.Unlock()
		}
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
	b.mu.Lock()
	out := make([]netip.AddrPort, len(ps))
	for i := range ps {
		out[i] = ps[i].got
	}
	b.mu.Unlock()
	return out, errs
}

func Classify(got []netip.AddrPort) (netip.AddrPort, bool) {
	answered := 0
	for _, a := range got {
		if a.IsValid() {
			answered++
		}
	}
	for _, a := range got {
		same := 0
		for _, c := range got {
			if c.IsValid() && c == a {
				same++
			}
		}
		if a.IsValid() && 2*same > answered {
			return a, false
		}
	}
	for i, a := range got {
		for _, c := range got[i+1:] {
			if a.IsValid() && c.IsValid() && c.Addr() == a.Addr() && c.Port() != a.Port() {
				return netip.AddrPort{}, true
			}
		}
	}
	return netip.AddrPort{}, false
}
