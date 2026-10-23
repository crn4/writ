package sig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"errors"

	"filippo.io/edwards25519"
	"github.com/hdevalence/ed25519consensus"
)

type Alg uint8

const (
	Ed25519 Alg = 1
	P256    Alg = 2
)

const (
	SignatureSize  = 64
	Ed25519KeySize = 32
	P256KeySize    = 33
	MaxKeySize     = P256KeySize
)

type Signature [SignatureSize]byte

var (
	ErrAlg = errors.New("sig: unknown algorithm")
	ErrKey = errors.New("sig: invalid public key")
)

type PublicKey struct {
	alg  Alg
	raw  [MaxKeySize]byte
	p256 *ecdsa.PublicKey
}

func ParsePublicKey(alg Alg, raw []byte) (PublicKey, error) {
	switch alg {
	case Ed25519:
		return parseEd25519(raw)
	case P256:
		return parseP256(raw)
	}
	return PublicKey{}, ErrAlg
}

func (k *PublicKey) Alg() Alg {
	return k.alg
}

func (k *PublicKey) AppendBytes(dst []byte) []byte {
	if k.alg == P256 {
		return append(dst, k.raw[:P256KeySize]...)
	}
	return append(dst, k.raw[:Ed25519KeySize]...)
}

func (k *PublicKey) Verify(msg []byte, s *Signature) bool {
	switch k.alg {
	case Ed25519:
		return ed25519consensus.Verify(ed25519.PublicKey(k.raw[:Ed25519KeySize]), msg, s[:])
	case P256:
		return verifyP256(k.p256, msg, s)
	}
	return false
}

func parseEd25519(raw []byte) (PublicKey, error) {
	if len(raw) != Ed25519KeySize {
		return PublicKey{}, ErrKey
	}
	var p edwards25519.Point
	if _, err := p.SetBytes(raw); err != nil || !bytes.Equal(p.Bytes(), raw) {
		return PublicKey{}, ErrKey
	}
	if p.MultByCofactor(&p).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return PublicKey{}, ErrKey
	}
	k := PublicKey{alg: Ed25519}
	copy(k.raw[:], raw)
	return k, nil
}

func parseP256(raw []byte) (PublicKey, error) {
	if len(raw) != P256KeySize {
		return PublicKey{}, ErrKey
	}
	curve := elliptic.P256()
	x, y := elliptic.UnmarshalCompressed(curve, raw)
	if x == nil {
		return PublicKey{}, ErrKey
	}
	var uncompressed [1 + 2*p256CoordSize]byte
	uncompressed[0] = 4
	x.FillBytes(uncompressed[1 : 1+p256CoordSize])
	y.FillBytes(uncompressed[1+p256CoordSize:])
	pub, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed[:])
	if err != nil {
		return PublicKey{}, ErrKey
	}
	k := PublicKey{alg: P256, p256: pub}
	copy(k.raw[:], raw)
	return k, nil
}
