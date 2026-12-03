package fresh

import (
	"bytes"
	"crypto/sha256"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	pulseVersion = 2
	pulseDomain  = "writ/pulse\x00"
	answerDomain = "writ/fresh-answer\x00"
	MaxSigners   = 1 << 10
	PeerVersion  = 3
	DefaultLag   = 20
)

type Signed struct {
	Anchor op.KeyID
	Time   uint64
	Sig    sig.Signature
}

type Pulse struct {
	Height uint64
	Hash   [32]byte
	Sigs   []Signed
}

type Answer struct {
	Anchor op.KeyID
	Pulse  Pulse
	Clock  uint64
	Sig    sig.Signature
}

func AppendPulseMessage(dst, chainID []byte, height uint64, hash *[32]byte, t uint64) []byte {
	dst = append(dst, pulseDomain...)
	dst = codec.AppendBytes(dst, chainID)
	dst = codec.AppendUint(dst, height)
	dst = append(dst, hash[:]...)
	return codec.AppendUint(dst, t)
}

func AppendAnswerMessage(dst, chainID []byte, nonce *Nonce, pulse *[32]byte, clock uint64) []byte {
	dst = append(dst, answerDomain...)
	dst = codec.AppendBytes(dst, chainID)
	dst = append(dst, nonce[:]...)
	dst = append(dst, pulse[:]...)
	return codec.AppendUint(dst, clock)
}

func (p *Pulse) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 4)
	dst = codec.AppendUint(dst, pulseVersion)
	dst = codec.AppendUint(dst, p.Height)
	dst = codec.AppendBytes(dst, p.Hash[:])
	dst = codec.AppendArray(dst, uint64(len(p.Sigs)))
	for i := range p.Sigs {
		s := &p.Sigs[i]
		dst = codec.AppendArray(dst, 3)
		dst = codec.AppendBytes(dst, s.Anchor[:])
		dst = codec.AppendUint(dst, s.Time)
		dst = codec.AppendBytes(dst, s.Sig[:])
	}
	return dst
}

func (p *Pulse) Digest() [32]byte {
	return sha256.Sum256(p.Append(nil))
}

func decodePulse(d *codec.Decoder, p *Pulse) error {
	if d.ArrayOf(4) != nil {
		return ErrWire
	}
	if v, err := d.Uint(); err != nil || v != pulseVersion {
		return ErrWire
	}
	h, err := d.Uint()
	if err != nil || h == 0 {
		return ErrWire
	}
	p.Height = h
	if d.FixedBytes(p.Hash[:]) != nil {
		return ErrWire
	}
	n, err := d.Array()
	if err != nil || n < 1 || n > MaxSigners {
		return ErrWire
	}
	p.Sigs = make([]Signed, n)
	for i := range p.Sigs {
		s := &p.Sigs[i]
		if d.ArrayOf(3) != nil || d.FixedBytes(s.Anchor[:]) != nil {
			return ErrWire
		}
		if s.Time, err = d.Uint(); err != nil || d.FixedBytes(s.Sig[:]) != nil {
			return ErrWire
		}
		if i > 0 && bytes.Compare(p.Sigs[i-1].Anchor[:], s.Anchor[:]) >= 0 {
			return ErrWire
		}
	}
	return nil
}

func DecodePulse(b []byte) (Pulse, error) {
	var p Pulse
	d := codec.NewDecoder(b)
	if decodePulse(&d, &p) != nil || d.Done() != nil {
		return Pulse{}, ErrWire
	}
	return p, nil
}

func (a *Answer) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 5)
	dst = codec.AppendUint(dst, pulseVersion)
	dst = codec.AppendBytes(dst, a.Anchor[:])
	dst = a.Pulse.Append(dst)
	dst = codec.AppendUint(dst, a.Clock)
	return codec.AppendBytes(dst, a.Sig[:])
}

func DecodeAnswer(b []byte) (Answer, error) {
	var a Answer
	d := codec.NewDecoder(b)
	if d.ArrayOf(5) != nil {
		return Answer{}, ErrWire
	}
	if v, err := d.Uint(); err != nil || v != pulseVersion {
		return Answer{}, ErrWire
	}
	if d.FixedBytes(a.Anchor[:]) != nil || decodePulse(&d, &a.Pulse) != nil {
		return Answer{}, ErrWire
	}
	c, err := d.Uint()
	if err != nil || d.FixedBytes(a.Sig[:]) != nil || d.Done() != nil {
		return Answer{}, ErrWire
	}
	a.Clock = c
	return a, nil
}
