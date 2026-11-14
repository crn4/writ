package invite

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"io"
	"slices"
	"time"

	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var (
	ErrNetwork = errors.New("invite: the network package does not match the invitation")
	ErrForeign = errors.New("invite: the operation is not an Enroll of this device's keys")
)

type guestStep uint8

const (
	guestSent guestStep = iota
	guestOffered
	guestConfirmed
	guestSigned
	guestClosed
)

type Offer struct {
	Bundle  []byte
	Network *bundle.Network
	Op      op.Op
}

type Guest struct {
	ticket Ticket
	req    Request
	s      *session
	hello  []byte
	box    []byte
	nonce  [nonceSize]byte
	bundle []byte
	raw    []byte
	op     op.Op
	step   guestStep
	now    func() time.Time
}

func NewGuest(t Ticket, req Request, now func() time.Time, rand io.Reader) (*Guest, []byte, error) {
	if !req.valid() {
		return nil, nil, ErrMessage
	}
	if uint64(now().Unix()) >= t.Expires {
		return nil, nil, ErrExpired
	}
	priv, err := ecdh.X25519().GenerateKey(rand)
	if err != nil {
		return nil, nil, err
	}
	pub := priv.PublicKey().Bytes()
	s, err := newSession(priv, t.Host[:], t.hash(), t.Host[:], pub)
	if err != nil {
		return nil, nil, err
	}
	g := &Guest{ticket: t, req: req, s: s, now: now}
	g.hello = appendHello(nil, pub, s.seal(labelRequest, req.append(nil)))
	return g, slices.Clone(g.hello), nil
}

func (g *Guest) live(want guestStep) error {
	if g.step == guestClosed {
		return ErrClosed
	}
	if g.step != want {
		g.Close()
		return ErrOrder
	}
	if uint64(g.now().Unix()) >= g.ticket.Expires {
		g.Close()
		return ErrExpired
	}
	return nil
}

func (g *Guest) fail(err error) error {
	g.Close()
	return err
}

func (g *Guest) Offer(msg []byte) error {
	if err := g.live(guestSent); err != nil {
		return err
	}
	if len(msg) > MaxMessage {
		return g.fail(ErrMessage)
	}
	plain, err := g.s.open(labelOffer, msg)
	if err != nil {
		return g.fail(err)
	}
	o, err := decodeOffer(plain)
	if err != nil || commit(&g.ticket.Host, &o.nonce) != g.ticket.Commit {
		return g.fail(ErrMessage)
	}
	n, err := bundle.Parse(o.bundle)
	if err != nil || !g.matches(n) {
		return g.fail(ErrNetwork)
	}
	lim := n.Genesis.Params.Limits
	var x op.Op
	if x.Decode(o.op, &lim) != nil || !bytes.Equal(x.Append(nil), o.op) || !g.own(&x) {
		return g.fail(ErrForeign)
	}
	g.nonce, g.box = o.nonce, append([]byte(nil), msg...)
	g.bundle, g.raw, g.op = o.bundle, o.op, x
	g.step = guestOffered
	return nil
}

func (g *Guest) matches(n *bundle.Network) bool {
	if !bytes.Equal(n.ChainID(), g.ticket.ChainID) || !n.HasURL(g.ticket.URL) {
		return false
	}
	return slices.ContainsFunc(n.Keys, func(k genesis.Key) bool {
		p, err := k.PubKey()
		return err == nil && p.Alg == g.ticket.Anchor.Alg && bytes.Equal(p.Bytes, g.ticket.Anchor.Bytes)
	})
}

func (g *Guest) own(x *op.Op) bool {
	e := &x.Body.Enroll
	return x.Kind == op.KindEnroll && bytes.Equal(x.ChainID, g.ticket.ChainID) &&
		e.Node.Alg == g.req.Node.Alg && bytes.Equal(e.Node.Bytes, g.req.Node.Bytes) &&
		e.WireGuard == g.req.WireGuard && bytes.Equal(e.Name, g.req.Name) && !e.HasReplace
}

func (g *Guest) Code() string {
	if g.step != guestOffered {
		return ""
	}
	return g.s.code(labelCode, g.hello, g.nonce[:])
}

func (g *Guest) HostCode() string {
	if g.step != guestOffered {
		return ""
	}
	return g.s.code(labelConfirm, g.hello, g.nonce[:], g.box)
}

func (g *Guest) Confirm(code string) (Offer, error) {
	if err := g.live(guestOffered); err != nil {
		return Offer{}, err
	}
	if !sameCode(code, g.s.code(labelConfirm, g.hello, g.nonce[:], g.box)) {
		return Offer{}, g.fail(ErrCode)
	}
	n, err := bundle.Parse(g.bundle)
	if err != nil {
		return Offer{}, g.fail(ErrNetwork)
	}
	lim := n.Genesis.Params.Limits
	var x op.Op
	if err := x.Decode(slices.Clone(g.raw), &lim); err != nil {
		return Offer{}, g.fail(ErrForeign)
	}
	g.step = guestConfirmed
	return Offer{Bundle: append([]byte(nil), g.bundle...), Network: n, Op: x}, nil
}

func (g *Guest) Sign(k *sig.PrivateKey, rand io.Reader) ([]byte, error) {
	if err := g.live(guestConfirmed); err != nil {
		return nil, err
	}
	pub := k.Public()
	if k.Alg() != g.req.Node.Alg || !bytes.Equal(pub.AppendBytes(nil), g.req.Node.Bytes) {
		return nil, g.fail(ErrForeign)
	}
	s, err := k.Sign(rand, op.AppendSigned(nil, &g.op))
	if err != nil {
		return nil, g.fail(err)
	}
	g.step = guestSigned
	return g.s.seal(labelSign, s[:]), nil
}

func (g *Guest) Notice(msg []byte) (Notice, error) {
	if g.step == guestClosed {
		return Notice{}, ErrClosed
	}
	if len(msg) > maxNotice {
		return Notice{}, g.fail(ErrMessage)
	}
	plain, err := g.s.open(labelNotice, msg)
	if err != nil {
		return Notice{}, g.fail(err)
	}
	n, err := decodeNotice(plain)
	if err != nil || n.Outcome == Added && g.step != guestSigned {
		return Notice{}, g.fail(ErrMessage)
	}
	g.Close()
	return n, nil
}

func (g *Guest) Close() {
	g.s.close()
	g.step = guestClosed
}
