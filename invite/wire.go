package invite

import (
	"bytes"
	"errors"
	"io"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	TokenSize = 32
	MaxOpen   = 256
	MaxPut    = MaxMessage + 128
	MaxGet    = 128
)

type Side uint8

const (
	GuestSide Side = 0
	HostSide  Side = 1
	Slots          = 2
)

var ErrWire = errors.New("invite: malformed mailbox request")

var openDomain = []byte("writ/invite-open\x00")

type Token [TokenSize]byte

type Open struct {
	Mailbox    Mailbox
	Key        op.PubKey
	Height     uint64
	HeaderHash [32]byte
	Expires    uint64
	Sig        sig.Signature
}

func (o *Open) appendBody(dst []byte) []byte {
	dst = codec.AppendArray(dst, 6)
	dst = codec.AppendUint(dst, version)
	dst = codec.AppendBytes(dst, o.Mailbox[:])
	dst = o.Key.Append(dst)
	dst = codec.AppendUint(dst, o.Height)
	dst = codec.AppendBytes(dst, o.HeaderHash[:])
	return codec.AppendUint(dst, o.Expires)
}

func (o *Open) message(chainID []byte) []byte {
	return o.appendBody(codec.AppendBytes(append([]byte(nil), openDomain...), chainID))
}

func (o *Open) Sign(k *sig.PrivateKey, chainID []byte, rand io.Reader) error {
	pub := k.Public()
	if k.Alg() != o.Key.Alg || !bytes.Equal(pub.AppendBytes(nil), o.Key.Bytes) {
		return ErrWire
	}
	s, err := k.Sign(rand, o.message(chainID))
	if err != nil {
		return err
	}
	o.Sig = s
	return nil
}

func (o *Open) Verify(k *sig.PublicKey, chainID []byte) bool {
	return k.Verify(o.message(chainID), &o.Sig)
}

func (o *Open) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = o.appendBody(dst)
	return codec.AppendBytes(dst, o.Sig[:])
}

func DecodeOpen(b []byte) (Open, error) {
	var o Open
	if len(b) > MaxOpen {
		return o, ErrWire
	}
	d := codec.NewDecoder(b)
	if d.ArrayOf(2) != nil || d.ArrayOf(6) != nil {
		return o, ErrWire
	}
	if v, err := d.Uint(); err != nil || v != version {
		return o, ErrWire
	}
	var err error
	if d.FixedBytes(o.Mailbox[:]) != nil {
		return o, ErrWire
	}
	if o.Key, err = op.DecodePubKey(&d); err != nil {
		return o, ErrWire
	}
	if o.Height, err = d.Uint(); err != nil || d.FixedBytes(o.HeaderHash[:]) != nil {
		return o, ErrWire
	}
	if o.Expires, err = d.Uint(); err != nil || d.FixedBytes(o.Sig[:]) != nil || d.Done() != nil {
		return o, ErrWire
	}
	return o, nil
}

type Slot struct {
	Mailbox Mailbox
	Side    Side
	Index   uint8
	Token   Token
}

func (s *Slot) append(dst []byte, n uint64) []byte {
	dst = codec.AppendArray(dst, n)
	dst = codec.AppendBytes(dst, s.Mailbox[:])
	dst = codec.AppendUint(dst, uint64(s.Side))
	dst = codec.AppendUint(dst, uint64(s.Index))
	return codec.AppendBytes(dst, s.Token[:])
}

func (s *Slot) decode(d *codec.Decoder, n int) error {
	if d.ArrayOf(n) != nil || d.FixedBytes(s.Mailbox[:]) != nil {
		return ErrWire
	}
	side, err := d.Uint()
	if err != nil || side > uint64(HostSide) {
		return ErrWire
	}
	i, err := d.Uint()
	if err != nil || i >= Slots {
		return ErrWire
	}
	s.Side, s.Index = Side(side), uint8(i)
	if d.FixedBytes(s.Token[:]) != nil {
		return ErrWire
	}
	return nil
}

func (s *Slot) Append(dst []byte) []byte { return s.append(dst, 4) }

func DecodeSlot(b []byte) (Slot, error) {
	var s Slot
	if len(b) > MaxGet {
		return s, ErrWire
	}
	d := codec.NewDecoder(b)
	if s.decode(&d, 4) != nil || d.Done() != nil {
		return s, ErrWire
	}
	return s, nil
}

type Put struct {
	Slot
	Payload []byte
}

func (p *Put) Append(dst []byte) []byte {
	return codec.AppendBytes(p.Slot.append(dst, 5), p.Payload)
}

func DecodePut(b []byte) (Put, error) {
	var p Put
	if len(b) > MaxPut {
		return p, ErrWire
	}
	d := codec.NewDecoder(b)
	if p.Slot.decode(&d, 5) != nil {
		return p, ErrWire
	}
	var err error
	if p.Payload, err = d.Bytes(); err != nil || len(p.Payload) == 0 || len(p.Payload) > MaxMessage || d.Done() != nil {
		return p, ErrWire
	}
	return p, nil
}
