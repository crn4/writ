package fresh

import (
	"errors"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	HeadVersion = 1
	wireVersion = HeadVersion
	NonceSize   = 32
	domain      = "writ/fresh\x00"
)

var ErrWire = errors.New("fresh: malformed message")

type Nonce [NonceSize]byte

type Response struct {
	Anchor     op.KeyID
	Height     uint64
	HeaderHash [32]byte
	Sig        sig.Signature
}

func AppendMessage(dst, chainID []byte, nonce *Nonce, headerHash *[32]byte) []byte {
	dst = append(dst, domain...)
	dst = codec.AppendBytes(dst, chainID)
	dst = append(dst, nonce[:]...)
	return append(dst, headerHash[:]...)
}

func AppendRequest(dst []byte, nonce *Nonce) []byte {
	return codec.AppendBytes(codec.AppendUint(codec.AppendArray(dst, 2), wireVersion), nonce[:])
}

func DecodeRequest(b []byte) (Nonce, error) {
	v, n, err := DecodeAnyRequest(b)
	if err != nil || v != wireVersion {
		return Nonce{}, ErrWire
	}
	return n, nil
}

func AppendPulseRequest(dst []byte, nonce *Nonce) []byte {
	return codec.AppendBytes(codec.AppendUint(codec.AppendArray(dst, 2), pulseVersion), nonce[:])
}

func AppendPeerRequest(dst []byte, nonce *Nonce) []byte {
	return codec.AppendBytes(codec.AppendUint(codec.AppendArray(dst, 2), PeerVersion), nonce[:])
}

func DecodeAnyRequest(b []byte) (uint64, Nonce, error) {
	var n Nonce
	d := codec.NewDecoder(b)
	if d.ArrayOf(2) != nil {
		return 0, n, ErrWire
	}
	v, err := d.Uint()
	if err != nil || v != wireVersion && v != pulseVersion && v != PeerVersion {
		return 0, n, ErrWire
	}
	if d.FixedBytes(n[:]) != nil || d.Done() != nil {
		return 0, n, ErrWire
	}
	return v, n, nil
}

func (r *Response) Append(dst []byte) []byte {
	dst = codec.AppendUint(codec.AppendArray(dst, 5), wireVersion)
	dst = codec.AppendBytes(dst, r.Anchor[:])
	dst = codec.AppendUint(dst, r.Height)
	dst = codec.AppendBytes(dst, r.HeaderHash[:])
	return codec.AppendBytes(dst, r.Sig[:])
}

func DecodeResponse(b []byte) (Response, error) {
	var r Response
	d := codec.NewDecoder(b)
	if d.ArrayOf(5) != nil {
		return r, ErrWire
	}
	if v, err := d.Uint(); err != nil || v != wireVersion {
		return r, ErrWire
	}
	if d.FixedBytes(r.Anchor[:]) != nil {
		return r, ErrWire
	}
	h, err := d.Uint()
	if err != nil || h == 0 {
		return r, ErrWire
	}
	r.Height = h
	if d.FixedBytes(r.HeaderHash[:]) != nil || d.FixedBytes(r.Sig[:]) != nil || d.Done() != nil {
		return r, ErrWire
	}
	return r, nil
}

type Anchor struct {
	ID  op.KeyID
	Key sig.PublicKey
}

type HeaderCheck func(height uint64, hash [32]byte) (Head, error)
