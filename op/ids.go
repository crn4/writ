package op

import (
	"crypto/sha256"
	"errors"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/sig"
)

const (
	KeyIDSize        = sha256.Size
	WireGuardKeySize = 32
	X25519           = sig.Alg(3)
	MaxDNS           = 4
)

var (
	ErrKey       = errors.New("op: invalid key")
	ErrRef       = errors.New("op: invalid reference")
	ErrUnordered = errors.New("op: set is not strictly ascending")
	ErrEmpty     = errors.New("op: list must not be empty")
	ErrTooLong   = errors.New("op: list exceeds limit")
	ErrValue     = errors.New("op: value out of range")
)

var keyIDDomain = [...]byte{'w', 'r', 'i', 't', '/', 'k', 'e', 'y', 0}

type KeyID [KeyIDSize]byte

func (k KeyID) IsRoot() bool {
	return k == KeyID{}
}

type PubKey struct {
	Alg   sig.Alg
	Bytes []byte
}

func (k PubKey) ID() KeyID {
	return keyID(k.Alg, k.Bytes)
}

func WireGuardID(key *[WireGuardKeySize]byte) KeyID {
	return keyID(X25519, key[:])
}

func NewPubKey(alg sig.Alg, b []byte) (PubKey, error) {
	if size := keySize(alg); size == 0 || len(b) != size {
		return PubKey{}, ErrKey
	}
	return PubKey{Alg: alg, Bytes: b}, nil
}

func keyID(alg sig.Alg, b []byte) KeyID {
	if len(b) > sig.MaxKeySize {
		panic(ErrKey)
	}
	var buf [len(keyIDDomain) + 1 + sig.MaxKeySize]byte
	n := copy(buf[:], keyIDDomain[:])
	buf[n] = byte(alg)
	n += 1 + copy(buf[n+1:], b)
	return sha256.Sum256(buf[:n])
}

func keySize(alg sig.Alg) int {
	switch alg {
	case sig.Ed25519:
		return sig.Ed25519KeySize
	case sig.P256:
		return sig.P256KeySize
	}
	return 0
}

func (k *PubKey) decode(d *codec.Decoder, _ *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	alg, err := d.Uint()
	if err != nil {
		return err
	}
	if alg > 0xff {
		return ErrKey
	}
	k.Alg = sig.Alg(alg)
	if k.Bytes, err = d.Bytes(); err != nil {
		return err
	}
	if size := keySize(k.Alg); size == 0 || len(k.Bytes) != size {
		return ErrKey
	}
	return nil
}

func DecodePubKey(d *codec.Decoder) (PubKey, error) {
	var k PubKey
	err := k.decode(d, nil)
	return k, err
}

func (k PubKey) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = codec.AppendUint(dst, uint64(k.Alg))
	return codec.AppendBytes(dst, k.Bytes)
}

func decodeKeyID(d *codec.Decoder, id *KeyID) error {
	if err := d.FixedBytes(id[:]); err != nil {
		return err
	}
	if id.IsRoot() {
		return ErrKey
	}
	return nil
}

func decodeAuthor(d *codec.Decoder, id *KeyID) error {
	if d.Null() {
		*id = KeyID{}
		return nil
	}
	return decodeKeyID(d, id)
}

func appendAuthor(dst []byte, id KeyID) []byte {
	if id.IsRoot() {
		return codec.AppendNull(dst)
	}
	return codec.AppendBytes(dst, id[:])
}

type EraRef struct {
	Author  KeyID
	Counter uint64
}

func (r *EraRef) decode(d *codec.Decoder, _ *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	if err := decodeAuthor(d, &r.Author); err != nil {
		return err
	}
	c, err := d.Uint32()
	if err != nil {
		return err
	}
	if c == 0 {
		return ErrRef
	}
	r.Counter = uint64(c)
	return nil
}

func (r EraRef) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = appendAuthor(dst, r.Author)
	return codec.AppendUint(dst, r.Counter)
}

type FactRef struct {
	Author  KeyID
	Counter uint64
	Index   uint32
}

func (r *FactRef) decode(d *codec.Decoder, _ *Limits) error {
	if err := d.ArrayOf(3); err != nil {
		return err
	}
	if err := decodeAuthor(d, &r.Author); err != nil {
		return err
	}
	c, err := d.Uint32()
	if err != nil {
		return err
	}
	if c == 0 {
		return ErrRef
	}
	r.Counter = uint64(c)
	r.Index, err = d.Uint32()
	return err
}

func (r FactRef) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 3)
	dst = appendAuthor(dst, r.Author)
	dst = codec.AppendUint(dst, r.Counter)
	return codec.AppendUint(dst, uint64(r.Index))
}
