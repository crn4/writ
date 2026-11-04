package intro

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync/atomic"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	MagicSize     = 4
	NonceSize     = 16
	MACSize       = delegation.CookieSize
	HelloSize     = CookieSize
	CookieSize    = MagicSize + NonceSize + op.KeyIDSize + MACSize
	IntroduceHead = MagicSize + op.KeyIDSize + MACSize + NonceSize
	MinDelegation = 213
	MinIntroduce  = IntroduceHead + MinDelegation + sig.SignatureSize
	MaxIntroduce  = delegation.IntroduceSize
	AckSize       = MagicSize + op.KeyIDSize + 8 + MACSize + NonceSize + sig.SignatureSize
	LeaveSize     = MagicSize + op.KeyIDSize + MACSize + sig.SignatureSize
)

const (
	introduceDomain = "writ/introduce\x00"
	ackDomain       = "writ/ack\x00"
	leaveDomain     = "writ/leave\x00"
)

type Type uint8

const (
	None Type = iota
	Hello
	Cookie
	Introduce
	Ack
	Leave
)

var (
	helloMagic     = [MagicSize]byte{'W', 'P', 'H', 'L'}
	cookieMagic    = [MagicSize]byte{'W', 'P', 'C', 'K'}
	introduceMagic = [MagicSize]byte{'W', 'P', 'I', 'N'}
	ackMagic       = [MagicSize]byte{'W', 'P', 'I', 'A'}
	leaveMagic     = [MagicSize]byte{'W', 'P', 'L', 'V'}
)

var ErrMember = errors.New("intro: the member key does not match the delegation")

type (
	Nonce [NonceSize]byte
	MAC   [MACSize]byte
)

type Request struct {
	From netip.AddrPort
	Held *atomic.Int32
	Size uint16
	Buf  [MaxIntroduce]byte
}

func (r *Request) Bytes() []byte { return r.Buf[:r.Size] }

func (r *Request) Release() {
	if r.Held != nil {
		r.Held.Add(-1)
		r.Held = nil
	}
}

func Kind(b []byte) Type {
	if len(b) < MagicSize || b[0] != 'W' || b[1] != 'P' {
		return None
	}
	switch [MagicSize]byte(b) {
	case helloMagic:
		return Hello
	case cookieMagic:
		return Cookie
	case introduceMagic:
		return Introduce
	case ackMagic:
		return Ack
	case leaveMagic:
		return Leave
	}
	return None
}

func AppendHello(dst []byte, n *Nonce, member *op.KeyID) []byte {
	dst = append(dst, helloMagic[:]...)
	dst = append(dst, n[:]...)
	dst = append(dst, member[:]...)
	return append(dst, make([]byte, MACSize)...)
}

func ParseHello(b []byte) (Nonce, op.KeyID, bool) {
	const end = MagicSize + NonceSize + op.KeyIDSize
	if len(b) != HelloSize || [MagicSize]byte(b) != helloMagic || !zero(b[end:]) {
		return Nonce{}, op.KeyID{}, false
	}
	return Nonce(b[MagicSize:]), op.KeyID(b[MagicSize+NonceSize:]), true
}

func AppendCookie(dst []byte, n *Nonce, member *op.KeyID, mac *MAC) []byte {
	dst = append(dst, cookieMagic[:]...)
	dst = append(dst, n[:]...)
	dst = append(dst, member[:]...)
	return append(dst, mac[:]...)
}

func ParseCookie(b []byte) (Nonce, op.KeyID, MAC, bool) {
	if len(b) != CookieSize || [MagicSize]byte(b) != cookieMagic {
		return Nonce{}, op.KeyID{}, MAC{}, false
	}
	return Nonce(b[MagicSize:]), op.KeyID(b[MagicSize+NonceSize:]), MAC(b[MagicSize+NonceSize+op.KeyIDSize:]), true
}

func head(b []byte) (op.KeyID, MAC) {
	return op.KeyID(b[MagicSize:]), MAC(b[MagicSize+op.KeyIDSize:])
}

func IntroduceHeader(b []byte) (op.KeyID, MAC, bool) {
	if len(b) < MinIntroduce || len(b) > MaxIntroduce || [MagicSize]byte(b) != introduceMagic {
		return op.KeyID{}, MAC{}, false
	}
	k, m := head(b)
	return k, m, true
}

func IntroduceNonce(b []byte) Nonce { return Nonce(b[IntroduceHead-NonceSize:]) }

type Introduction struct {
	Member     op.KeyID
	Cookie     MAC
	Nonce      Nonce
	Delegation delegation.Delegation
	Sig        sig.Signature
}

func AppendIntroduce(dst []byte, cookie *MAC, nonce *Nonce, d *delegation.Delegation, member *sig.PrivateKey, rand io.Reader) ([]byte, error) {
	id := d.Member.ID()
	start := len(dst)
	dst = append(dst, introduceMagic[:]...)
	dst = append(dst, id[:]...)
	dst = append(dst, cookie[:]...)
	dst = append(dst, nonce[:]...)
	dst = d.Append(dst)
	if len(dst)-start+sig.SignatureSize > MaxIntroduce {
		return nil, delegation.ErrSize
	}
	pub := member.Public()
	if pk, err := op.NewPubKey(pub.Alg(), pub.AppendBytes(nil)); err != nil || pk.ID() != id {
		return nil, ErrMember
	}
	return sign(dst, start, introduceDomain, member, nil, rand)
}

func ParseIntroduce(b []byte, in *Introduction) error {
	id, mac, ok := IntroduceHeader(b)
	if !ok {
		return delegation.ErrSize
	}
	end := len(b) - sig.SignatureSize
	if err := in.Delegation.Decode(b[IntroduceHead:end]); err != nil {
		return err
	}
	if in.Delegation.Member.ID() != id {
		return ErrMember
	}
	in.Member, in.Cookie, in.Nonce, in.Sig = id, mac, IntroduceNonce(b), sig.Signature(b[end:])
	return nil
}

func VerifyIntroduce(b []byte, member *sig.PublicKey) bool {
	return verify(b, introduceDomain, member, nil)
}

func verify(b []byte, domain string, k *sig.PublicKey, chainID []byte) bool {
	if len(b) < sig.SignatureSize || len(b) > MaxIntroduce || len(chainID) > op.MaxChainID {
		return false
	}
	end := len(b) - sig.SignatureSize
	var buf [len(introduceDomain) + 9 + op.MaxChainID + MaxIntroduce]byte
	msg := append(buf[:0], domain...)
	if chainID != nil {
		msg = codec.AppendBytes(msg, chainID)
	}
	s := sig.Signature(b[end:])
	return k.Verify(append(msg, b[:end]...), &s)
}

func sign(dst []byte, start int, domain string, k *sig.PrivateKey, chainID []byte, rand io.Reader) ([]byte, error) {
	var buf [len(introduceDomain) + 9 + op.MaxChainID + MaxIntroduce]byte
	if len(chainID) > op.MaxChainID {
		return nil, delegation.ErrValue
	}
	msg := append(buf[:0], domain...)
	if chainID != nil {
		msg = codec.AppendBytes(msg, chainID)
	}
	s, err := k.Sign(rand, append(msg, dst[start:]...))
	if err != nil {
		return nil, err
	}
	return append(dst, s[:]...), nil
}

type Acknowledgement struct {
	Member   op.KeyID
	NotAfter uint64
	Cookie   MAC
	Nonce    Nonce
	Sig      sig.Signature
}

func AppendAck(dst, chainID []byte, member *op.KeyID, notAfter uint64, cookie *MAC, nonce *Nonce, node *sig.PrivateKey, rand io.Reader) ([]byte, error) {
	start := len(dst)
	dst = append(dst, ackMagic[:]...)
	dst = append(dst, member[:]...)
	dst = binary.BigEndian.AppendUint64(dst, notAfter)
	dst = append(dst, cookie[:]...)
	dst = append(dst, nonce[:]...)
	return sign(dst, start, ackDomain, node, chainID, rand)
}

func ParseAck(b []byte) (Acknowledgement, bool) {
	if len(b) != AckSize || [MagicSize]byte(b) != ackMagic {
		return Acknowledgement{}, false
	}
	const at = MagicSize + op.KeyIDSize
	return Acknowledgement{Member: op.KeyID(b[MagicSize:]), NotAfter: binary.BigEndian.Uint64(b[at:]), Cookie: MAC(b[at+8:]),
		Nonce: Nonce(b[at+8+MACSize:]), Sig: sig.Signature(b[AckSize-sig.SignatureSize:])}, true
}

func VerifyAck(b, chainID []byte, node *sig.PublicKey) bool {
	_, ok := ParseAck(b)
	return ok && chainID != nil && verify(b, ackDomain, node, chainID)
}

func AppendLeave(dst []byte, cookie *MAC, member *sig.PrivateKey, rand io.Reader) ([]byte, error) {
	pub := member.Public()
	pk, err := op.NewPubKey(pub.Alg(), pub.AppendBytes(nil))
	if err != nil {
		return nil, err
	}
	id := pk.ID()
	start := len(dst)
	dst = append(dst, leaveMagic[:]...)
	dst = append(dst, id[:]...)
	dst = append(dst, cookie[:]...)
	return sign(dst, start, leaveDomain, member, nil, rand)
}

func LeaveHeader(b []byte) (op.KeyID, MAC, bool) {
	if len(b) != LeaveSize || [MagicSize]byte(b) != leaveMagic {
		return op.KeyID{}, MAC{}, false
	}
	k, m := head(b)
	return k, m, true
}

func VerifyLeave(b []byte, member *sig.PublicKey) bool {
	_, _, ok := LeaveHeader(b)
	return ok && verify(b, leaveDomain, member, nil)
}

func zero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
