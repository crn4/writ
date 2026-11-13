package fresh

import (
	"errors"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const NonceSize = 32

var ErrWire = errors.New("fresh: malformed message")

type Nonce [NonceSize]byte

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
	if err != nil || v != pulseVersion && v != PeerVersion {
		return 0, n, ErrWire
	}
	if d.FixedBytes(n[:]) != nil || d.Done() != nil {
		return 0, n, ErrWire
	}
	return v, n, nil
}

type Anchor struct {
	ID  op.KeyID
	Key sig.PublicKey
}

type HeaderCheck func(height uint64, hash [32]byte) (Head, error)
