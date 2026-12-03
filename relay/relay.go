package relay

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	Size         = 64
	NonceSize    = 16
	HeaderSize   = 4 + op.KeyIDSize
	MinPacket    = 32
	MaxHandshake = 148
	wireVersion  = 1
	domain       = "writ/relay-register\x00"
)

var (
	helloMagic     = [4]byte{'W', 'R', 'H', 'I'}
	challengeMagic = [4]byte{'W', 'R', 'C', 'H'}
	registerMagic  = [4]byte{'W', 'R', 'R', 'G'}
	ackMagic       = [4]byte{'W', 'R', 'O', 'K'}
	dataMagic      = [4]byte{'W', 'R', 'D', 'T'}
)

var ErrWire = errors.New("relay: malformed message")

type Nonce [NonceSize]byte

func AppendHello(dst []byte) []byte {
	return append(append(dst, helloMagic[:]...), make([]byte, Size-4)...)
}

func IsHello(b []byte) bool {
	return len(b) == Size && [4]byte(b[:4]) == helloMagic && zero(b[4:])
}

func AppendChallenge(dst []byte, n *Nonce) []byte { return appendNonce(dst, challengeMagic, n) }

func ParseChallenge(b []byte) (Nonce, bool) { return parseNonce(b, challengeMagic) }

func AppendAck(dst []byte, n *Nonce) []byte { return appendNonce(dst, ackMagic, n) }

func ParseAck(b []byte) (Nonce, bool) { return parseNonce(b, ackMagic) }

func appendNonce(dst []byte, magic [4]byte, n *Nonce) []byte {
	dst = append(append(dst, magic[:]...), n[:]...)
	return append(dst, make([]byte, Size-4-NonceSize)...)
}

func parseNonce(b []byte, magic [4]byte) (Nonce, bool) {
	if len(b) != Size || [4]byte(b[:4]) != magic || !zero(b[4+NonceSize:]) {
		return Nonce{}, false
	}
	return Nonce(b[4 : 4+NonceSize]), true
}

type Register struct {
	Node  op.PubKey
	Nonce Nonce
	Sig   sig.Signature
}

func (r *Register) appendBody(dst []byte) []byte {
	dst = codec.AppendUint(codec.AppendArray(dst, 3), wireVersion)
	dst = r.Node.Append(dst)
	return codec.AppendBytes(dst, r.Nonce[:])
}

func (r *Register) AppendMessage(dst, chainID []byte) []byte {
	return r.appendBody(codec.AppendBytes(append(dst, domain...), chainID))
}

func (r *Register) Append(dst []byte) []byte {
	dst = codec.AppendArray(append(dst, registerMagic[:]...), 2)
	return codec.AppendBytes(r.appendBody(dst), r.Sig[:])
}

func (r *Register) Sign(k *sig.PrivateKey, chainID []byte, rand io.Reader) error {
	s, err := k.Sign(rand, r.AppendMessage(nil, chainID))
	if err != nil {
		return err
	}
	r.Sig = s
	return nil
}

func Signer(node op.PubKey, k *sig.PrivateKey, chainID []byte, rand io.Reader) func(Nonce) ([]byte, error) {
	return func(n Nonce) ([]byte, error) {
		r := Register{Node: node, Nonce: n}
		if err := r.Sign(k, chainID, rand); err != nil {
			return nil, err
		}
		return r.Append(nil), nil
	}
}

func (r *Register) Verify(k *sig.PublicKey, chainID, buf []byte) bool {
	return k.Verify(r.AppendMessage(buf[:0], chainID), &r.Sig)
}

func IsRegister(b []byte) bool { return len(b) > 4 && [4]byte(b[:4]) == registerMagic }

func DecodeRegister(b []byte) (Register, error) {
	var r Register
	if !IsRegister(b) {
		return r, ErrWire
	}
	d := codec.NewDecoder(b[4:])
	if d.ArrayOf(2) != nil || d.ArrayOf(3) != nil {
		return Register{}, ErrWire
	}
	if v, err := d.Uint(); err != nil || v != wireVersion {
		return Register{}, ErrWire
	}
	var err error
	if r.Node, err = op.DecodePubKey(&d); err != nil {
		return Register{}, ErrWire
	}
	if d.FixedBytes(r.Nonce[:]) != nil || d.FixedBytes(r.Sig[:]) != nil || d.Done() != nil {
		return Register{}, ErrWire
	}
	r.Node.Bytes = bytes.Clone(r.Node.Bytes)
	return r, nil
}

const TargetPrefix = "relay:"

func Target(via netip.AddrPort, peer *op.KeyID) string {
	return TargetPrefix + hex.EncodeToString(peer[:]) + "@" + via.String()
}

func AppendHeader(dst []byte, id *op.KeyID) []byte {
	return append(append(dst, dataMagic[:]...), id[:]...)
}

func IsData(b []byte) bool { return len(b) >= 4 && [4]byte(b[:4]) == dataMagic }

func ParseData(b []byte, max int) (*op.KeyID, []byte, bool) {
	if len(b) < HeaderSize+MinPacket || len(b) > HeaderSize+max || !IsData(b) {
		return nil, nil, false
	}
	p := b[HeaderSize:]
	if p[1] != 0 || p[2] != 0 || p[3] != 0 || !wireGuardSize(p[0], len(p)) {
		return nil, nil, false
	}
	return (*op.KeyID)(b[4:HeaderSize]), p, true
}

func wireGuardSize(typ byte, n int) bool {
	switch typ {
	case 1:
		return n == MaxHandshake
	case 2:
		return n == 92
	case 3:
		return n == 64
	case 4:
		return n%16 == 0
	}
	return false
}

func zero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
