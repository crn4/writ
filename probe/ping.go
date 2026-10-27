package probe

import (
	"encoding/binary"
	"io"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	PingSize   = 4 + 2*op.KeyIDSize + 8 + NonceSize + sig.SignatureSize
	pingDomain = "writ/ping\x00"
)

var (
	pingMagic = [4]byte{'W', 'P', 'P', 'I'}
	pongMagic = [4]byte{'W', 'P', 'P', 'O'}
)

type Ping struct {
	From  op.KeyID
	To    op.KeyID
	Time  uint64
	Nonce Nonce
	Sig   sig.Signature
}

func (p *Ping) appendBody(dst []byte) []byte {
	dst = append(dst, pingMagic[:]...)
	dst = append(dst, p.From[:]...)
	dst = append(dst, p.To[:]...)
	dst = binary.BigEndian.AppendUint64(dst, p.Time)
	return append(dst, p.Nonce[:]...)
}

func (p *Ping) AppendMessage(dst, chainID []byte) []byte {
	return p.appendBody(codec.AppendBytes(append(dst, pingDomain...), chainID))
}

func (p *Ping) Append(dst []byte) []byte { return append(p.appendBody(dst), p.Sig[:]...) }

func (p *Ping) Sign(k *sig.PrivateKey, chainID []byte, rand io.Reader) error {
	s, err := k.Sign(rand, p.AppendMessage(nil, chainID))
	if err != nil {
		return err
	}
	p.Sig = s
	return nil
}

func (p *Ping) Verify(k *sig.PublicKey, chainID, buf []byte) bool {
	return k.Verify(p.AppendMessage(buf[:0], chainID), &p.Sig)
}

func IsPing(b []byte) bool { return len(b) == PingSize && [4]byte(b[:4]) == pingMagic }

func ParsePing(b []byte) (Ping, bool) {
	if !IsPing(b) {
		return Ping{}, false
	}
	var p Ping
	o := 4
	o += copy(p.From[:], b[o:])
	o += copy(p.To[:], b[o:])
	p.Time = binary.BigEndian.Uint64(b[o:])
	o += 8
	o += copy(p.Nonce[:], b[o:])
	copy(p.Sig[:], b[o:])
	return p, true
}

func AppendPong(dst []byte, n *Nonce) []byte {
	dst = append(append(dst, pongMagic[:]...), n[:]...)
	return append(dst, make([]byte, Size-4-NonceSize)...)
}

func IsPong(b []byte) bool { return len(b) == Size && [4]byte(b[:4]) == pongMagic }

func ParsePong(b []byte) (Nonce, bool) {
	if len(b) != Size || [4]byte(b[:4]) != pongMagic || !zero(b[4+NonceSize:]) {
		return Nonce{}, false
	}
	return Nonce(b[4 : 4+NonceSize]), true
}
