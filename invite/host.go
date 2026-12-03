package invite

import (
	"crypto/ecdh"
	"io"
	"slices"
	"time"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	Lifetime  = 5 * time.Minute
	OpenSlack = Lifetime + time.Minute
	BoxGrace  = 45 * time.Second
)

type hostStep uint8

const (
	hostWaiting hostStep = iota
	hostRequested
	hostOffered
	hostConfirmed
	hostSigned
	hostRefused
	hostClosed
)

type Host struct {
	ticket Ticket
	hash   [32]byte
	priv   *ecdh.PrivateKey
	nonce  [nonceSize]byte
	s      *session
	req    Request
	hello  []byte
	box    []byte
	d      *draft.Draft
	step   hostStep
	now    func() time.Time
}

func NewHost(chainID []byte, anchorURL string, anchor op.PubKey, expires time.Time, now func() time.Time, rand io.Reader) (*Host, error) {
	if !validURL(anchorURL) {
		return nil, ErrURL
	}
	if !validChainID(chainID) {
		return nil, ErrTicket
	}
	if t := now(); !expires.After(t) || expires.Sub(t) > Lifetime {
		return nil, ErrExpiry
	}
	priv, err := ecdh.X25519().GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	h := &Host{priv: priv, now: now}
	if _, err := io.ReadFull(rand, h.nonce[:]); err != nil {
		return nil, err
	}
	h.ticket = Ticket{ChainID: chainID, URL: anchorURL, Anchor: anchor, Expires: uint64(expires.Unix())}
	copy(h.ticket.Host[:], priv.PublicKey().Bytes())
	h.ticket.Commit = commit(&h.ticket.Host, &h.nonce)
	h.hash = h.ticket.hash()
	return h, nil
}

func (h *Host) Ticket() Ticket { return h.ticket }

func (h *Host) live(want hostStep) error {
	if h.step == hostClosed || h.step == hostRefused {
		return ErrClosed
	}
	if h.step != want {
		h.Close()
		return ErrOrder
	}
	if uint64(h.now().Unix()) >= h.ticket.Expires {
		h.Close()
		return ErrExpired
	}
	return nil
}

func (h *Host) fail(err error) error {
	h.Close()
	return err
}

func (h *Host) Request(msg []byte) (Request, error) {
	if err := h.live(hostWaiting); err != nil {
		return Request{}, err
	}
	guest, box, err := decodeHello(msg)
	if err != nil {
		return Request{}, h.fail(err)
	}
	if h.s, err = newSession(h.priv, guest[:], h.hash, h.ticket.Host[:], guest[:]); err != nil {
		return Request{}, h.fail(err)
	}
	plain, err := h.s.open(labelRequest, box)
	if err != nil {
		return Request{}, h.fail(err)
	}
	if h.req, err = decodeRequest(plain); err != nil {
		return Request{}, h.fail(err)
	}
	h.hello = append([]byte(nil), msg...)
	h.step = hostRequested
	return h.req, nil
}

func (h *Host) Offer(bundle []byte, d *draft.Draft) ([]byte, error) {
	if err := h.live(hostRequested); err != nil {
		return nil, err
	}
	o := offer{nonce: h.nonce, bundle: bundle, op: d.Op.Append(nil)}
	plain := o.append(nil)
	if len(plain)+chacha20poly1305.Overhead > MaxMessage {
		return nil, h.fail(ErrMessage)
	}
	h.d = d
	h.box = h.s.seal(labelOffer, plain)
	h.step = hostOffered
	return slices.Clone(h.box), nil
}

func (h *Host) Check(code string) (string, error) {
	if err := h.live(hostOffered); err != nil {
		return "", err
	}
	if !sameCode(code, h.s.code(labelCode, h.hello, h.nonce[:])) {
		h.step = hostRefused
		return "", ErrCode
	}
	h.step = hostConfirmed
	return h.s.code(labelConfirm, h.hello, h.nonce[:], h.box), nil
}

func (h *Host) Signature(msg []byte) error {
	if err := h.live(hostConfirmed); err != nil {
		return err
	}
	if len(msg) != sig.SignatureSize+chacha20poly1305.Overhead {
		return h.fail(ErrMessage)
	}
	plain, err := h.s.open(labelSign, msg)
	if err != nil {
		return h.fail(ErrMessage)
	}
	var s sig.Signature
	copy(s[:], plain)
	if err := h.d.Add(h.req.Node, &s); err != nil {
		return h.fail(ErrMessage)
	}
	h.step = hostSigned
	return nil
}

func (h *Host) Notice(n Notice) ([]byte, error) {
	defer h.Close()
	if h.step == hostClosed || h.s == nil {
		return nil, ErrClosed
	}
	if !n.valid() || n.Outcome == Added && h.step != hostSigned || h.step == hostRefused && n.Outcome != Cancelled {
		return nil, ErrOrder
	}
	return h.s.seal(labelNotice, n.append(nil)), nil
}

func (h *Host) Close() {
	if h.s != nil {
		h.s.close()
	}
	h.step = hostClosed
}
