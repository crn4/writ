package member

import (
	"context"
	"errors"
	"io"
	"net/netip"

	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var (
	ErrNoCookie = errors.New("member: no node address answered the hello")
	ErrNoAck    = errors.New("member: the node did not acknowledge the introduction")
	ErrNoAddr   = errors.New("member: the node has no known address")
)

type Exchanger interface {
	Ask(ctx context.Context, to netip.AddrPort, msg []byte, match func([]byte) bool) ([]byte, error)
	SendTo(to netip.AddrPort, msg []byte) error
}

type Target struct {
	ID        op.KeyID
	Key       sig.PublicKey
	WireGuard [32]byte
	Addrs     []netip.AddrPort
}

type Handshake struct {
	ChainID    []byte
	Delegation *delegation.Delegation
	Key        *sig.PrivateKey
	Net        Exchanger
	Rand       io.Reader
}

type cookieAt struct {
	at     netip.AddrPort
	cookie intro.MAC
}

func (h *Handshake) member() op.KeyID { return h.Delegation.Member.ID() }

func (h *Handshake) cookie(ctx context.Context, addrs []netip.AddrPort) (cookieAt, error) {
	if len(addrs) == 0 {
		return cookieAt{}, ErrNoAddr
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	id := h.member()
	got := make(chan cookieAt, len(addrs))
	failed := make(chan struct{}, len(addrs))
	for _, a := range addrs {
		var n intro.Nonce
		if _, err := io.ReadFull(h.Rand, n[:]); err != nil {
			return cookieAt{}, err
		}
		go func() {
			b, err := h.Net.Ask(ctx, a, intro.AppendHello(nil, &n, &id), func(m []byte) bool {
				gn, gid, _, ok := intro.ParseCookie(m)
				return ok && gn == n && gid == id
			})
			if err != nil {
				failed <- struct{}{}
				return
			}
			_, _, mac, _ := intro.ParseCookie(b)
			got <- cookieAt{a, mac}
		}()
	}
	for range addrs {
		select {
		case c := <-got:
			return c, nil
		case <-failed:
		}
	}
	return cookieAt{}, ErrNoCookie
}

func (h *Handshake) Acknowledges(b []byte, node *sig.PublicKey, cookie *intro.MAC, nonce *intro.Nonce) bool {
	a, ok := intro.ParseAck(b)
	return ok && a.Member == h.member() && a.Cookie == *cookie && a.Nonce == *nonce && a.NotAfter == h.Delegation.NotAfter &&
		intro.VerifyAck(b, h.ChainID, node)
}

func (h *Handshake) Join(ctx context.Context, t *Target) (netip.AddrPort, intro.MAC, error) {
	c, err := h.cookie(ctx, t.Addrs)
	if err != nil {
		return netip.AddrPort{}, intro.MAC{}, err
	}
	var nonce intro.Nonce
	if _, err := io.ReadFull(h.Rand, nonce[:]); err != nil {
		return netip.AddrPort{}, intro.MAC{}, err
	}
	msg, err := intro.AppendIntroduce(nil, &c.cookie, &nonce, h.Delegation, h.Key, h.Rand)
	if err != nil {
		return netip.AddrPort{}, intro.MAC{}, err
	}
	if _, err := h.Net.Ask(ctx, c.at, msg, func(b []byte) bool { return h.Acknowledges(b, &t.Key, &c.cookie, &nonce) }); err != nil {
		return c.at, c.cookie, ErrNoAck
	}
	return c.at, c.cookie, nil
}

func (h *Handshake) Leave(ctx context.Context, at netip.AddrPort, last intro.MAC) error {
	cookie := last
	if c, err := h.cookie(ctx, []netip.AddrPort{at}); err == nil {
		cookie = c.cookie
	}
	msg, err := intro.AppendLeave(nil, &cookie, h.Key, h.Rand)
	if err != nil {
		return err
	}
	return h.Net.SendTo(at, msg)
}
