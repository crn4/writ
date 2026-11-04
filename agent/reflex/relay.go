package reflex

import (
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"net/netip"
	"strings"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/sig"
	"golang.zx2c4.com/wireguard/conn"
)

var (
	ErrEndpoint = errors.New("reflex: malformed relay endpoint")
	ErrTooLarge = errors.New("reflex: packet too large to relay")
	ErrNoReply  = errors.New("reflex: the relay did not answer")
	ErrRefused  = errors.New("reflex: the relay refused the registration")
)

type relayKey struct {
	via  netip.AddrPort
	peer op.KeyID
}

type relayEndpoint struct {
	relayKey
	dst   conn.Endpoint
	str   string
	bytes []byte
}

func (e *relayEndpoint) ClearSrc()           {}
func (e *relayEndpoint) SrcToString() string { return "" }
func (e *relayEndpoint) DstToString() string { return e.str }
func (e *relayEndpoint) DstToBytes() []byte  { return e.bytes }
func (e *relayEndpoint) DstIP() netip.Addr   { return e.via.Addr() }
func (e *relayEndpoint) SrcIP() netip.Addr   { return netip.Addr{} }

func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	rest, ok := strings.CutPrefix(s, relay.TargetPrefix)
	if !ok {
		return b.Bind.ParseEndpoint(s)
	}
	id, addr, ok := strings.Cut(rest, "@")
	var k relayKey
	if raw, err := hex.DecodeString(id); !ok || err != nil || len(raw) != len(k.peer) {
		return nil, ErrEndpoint
	} else {
		copy(k.peer[:], raw)
	}
	via, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, ErrEndpoint
	}
	k.via = unmap(via)
	return b.relayEndpoint(k)
}

func (b *Bind) relayEndpoint(k relayKey) (*relayEndpoint, error) {
	b.made.Lock()
	defer b.made.Unlock()
	old := b.relays.Load()
	if old != nil {
		if e, ok := (*old)[k]; ok {
			return e, nil
		}
	}
	dst, err := b.Bind.ParseEndpoint(k.via.String())
	if err != nil {
		return nil, err
	}
	e := &relayEndpoint{relayKey: k, dst: dst, str: relay.Target(k.via, &k.peer)}
	e.bytes = []byte(e.str)
	m := map[relayKey]*relayEndpoint{k: e}
	if old != nil {
		m = maps.Clone(*old)
		m[k] = e
	}
	b.relays.Store(&m)
	return e, nil
}

func (b *Bind) KeepRelays(peers map[op.KeyID]sig.PublicKey) {
	b.made.Lock()
	defer b.made.Unlock()
	old := b.relays.Load()
	if old == nil {
		return
	}
	m := make(map[relayKey]*relayEndpoint, len(*old))
	for k, e := range *old {
		if _, ok := peers[k.peer]; ok {
			m[k] = e
		}
	}
	b.relays.Store(&m)
}

func (b *Bind) unwrap(buf []byte, size *int, ep *conn.Endpoint) bool {
	id, p, ok := relay.ParseData(buf[:*size], len(buf)-relay.HeaderSize)
	m := b.relays.Load()
	if !ok || m == nil {
		return false
	}
	e, ok := (*m)[relayKey{unmap(source(*ep)), *id}]
	if !ok {
		return false
	}
	*size = copy(buf, p)
	*ep = e
	return true
}

type batch struct {
	bufs [][]byte
	mem  [][]byte
}

func (b *Bind) Send(bufs [][]byte, ep conn.Endpoint) error {
	e, ok := ep.(*relayEndpoint)
	if !ok {
		return b.Bind.Send(bufs, ep)
	}
	bt := b.pool.Get().(*batch)
	defer b.pool.Put(bt)
	for len(bt.mem) < len(bufs) {
		bt.mem = append(bt.mem, make([]byte, 0, relay.HeaderSize+b.max))
		bt.bufs = append(bt.bufs, nil)
	}
	for i, p := range bufs {
		if len(p) > b.max {
			return ErrTooLarge
		}
		bt.bufs[i] = append(relay.AppendHeader(bt.mem[i][:0], &e.peer), p...)
	}
	return b.Bind.Send(bt.bufs[:len(bufs)], e.dst)
}

type exchange struct {
	from  netip.AddrPort
	match func([]byte) bool
	got   chan []byte
}

func (b *Bind) reply(m []byte, ep conn.Endpoint) {
	from := unmap(source(ep))
	b.xmu.Lock()
	defer b.xmu.Unlock()
	for i, x := range b.exchanges {
		if x.from == from && x.match(m) {
			x.got <- append([]byte(nil), m...)
			b.exchanges = append(b.exchanges[:i], b.exchanges[i+1:]...)
			return
		}
	}
}

func (b *Bind) ask(ctx context.Context, to netip.AddrPort, msg []byte, match func([]byte) bool) ([]byte, error) {
	x := &exchange{from: unmap(to), match: match, got: make(chan []byte, 1)}
	b.xmu.Lock()
	b.exchanges = append(b.exchanges, x)
	b.xmu.Unlock()
	b.exchanging.Add(1)
	defer func() {
		b.exchanging.Add(-1)
		b.xmu.Lock()
		for i, y := range b.exchanges {
			if y == x {
				b.exchanges = append(b.exchanges[:i], b.exchanges[i+1:]...)
				break
			}
		}
		b.xmu.Unlock()
	}()
	dst, err := b.Bind.ParseEndpoint(x.from.String())
	if err != nil {
		return nil, err
	}
	if err := b.Bind.Send([][]byte{msg}, dst); err != nil {
		return nil, err
	}
	select {
	case m := <-x.got:
		return m, nil
	case <-ctx.Done():
		return nil, ErrNoReply
	}
}

func (b *Bind) Hello(vias []netip.AddrPort) {
	hello := relay.AppendHello(nil)
	for _, via := range vias {
		if dst, err := b.Bind.ParseEndpoint(via.String()); err == nil {
			b.Bind.Send([][]byte{hello}, dst)
		}
	}
}

func (b *Bind) Register(ctx context.Context, via netip.AddrPort, sign func(relay.Nonce) ([]byte, error)) error {
	m, err := b.ask(ctx, via, relay.AppendHello(nil), func(m []byte) bool { _, ok := relay.ParseChallenge(m); return ok })
	if err != nil {
		return err
	}
	n, _ := relay.ParseChallenge(m)
	reg, err := sign(n)
	if err != nil {
		return err
	}
	m, err = b.ask(ctx, via, reg, func(m []byte) bool { _, ok := relay.ParseAck(m); return ok })
	if err != nil {
		return err
	}
	if got, _ := relay.ParseAck(m); got != n {
		return ErrRefused
	}
	return nil
}

func (b *Bind) Ask(ctx context.Context, to netip.AddrPort, msg []byte, match func([]byte) bool) ([]byte, error) {
	return b.ask(ctx, to, msg, match)
}

func (b *Bind) SendTo(to netip.AddrPort, msg []byte) error {
	dst, err := b.Bind.ParseEndpoint(unmap(to).String())
	if err != nil {
		return err
	}
	return b.Bind.Send([][]byte{msg}, dst)
}
