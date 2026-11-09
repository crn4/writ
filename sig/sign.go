package sig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
)

const SecretSize = 32

var (
	ErrSecret = errors.New("sig: invalid private key")
	p256Half  = new(big.Int).Rsh(elliptic.P256().Params().N, 1)
)

type PrivateKey struct {
	alg  Alg
	ed   ed25519.PrivateKey
	p256 *ecdsa.PrivateKey
	pub  PublicKey
}

func GenerateKey(alg Alg, rand io.Reader) (PrivateKey, error) {
	var secret [SecretSize]byte
	defer clear(secret[:])
	switch alg {
	case Ed25519:
		if _, err := io.ReadFull(rand, secret[:]); err != nil {
			return PrivateKey{}, err
		}
	case P256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand)
		if err != nil {
			return PrivateKey{}, err
		}
		k.D.FillBytes(secret[:])
	default:
		return PrivateKey{}, ErrAlg
	}
	return NewPrivateKey(alg, secret[:])
}

func NewPrivateKey(alg Alg, secret []byte) (PrivateKey, error) {
	if len(secret) != SecretSize {
		return PrivateKey{}, ErrSecret
	}
	k := PrivateKey{alg: alg}
	var raw []byte
	switch alg {
	case Ed25519:
		k.ed = ed25519.NewKeyFromSeed(secret)
		raw = k.ed.Public().(ed25519.PublicKey)
	case P256:
		p, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), secret)
		if err != nil {
			return PrivateKey{}, ErrSecret
		}
		k.p256 = p
		raw = compressP256(&p.PublicKey)
	default:
		return PrivateKey{}, ErrAlg
	}
	pub, err := ParsePublicKey(alg, raw)
	if err != nil {
		return PrivateKey{}, ErrSecret
	}
	k.pub = pub
	return k, nil
}

func compressP256(p *ecdsa.PublicKey) []byte {
	u, err := p.Bytes()
	if err != nil {
		return nil
	}
	out := make([]byte, P256KeySize)
	out[0] = 2 | u[len(u)-1]&1
	copy(out[1:], u[1:1+p256CoordSize])
	return out
}

func (k *PrivateKey) Alg() Alg {
	return k.alg
}

func (k *PrivateKey) Public() PublicKey {
	return k.pub
}

func (k *PrivateKey) AppendSecret(dst []byte) []byte {
	switch k.alg {
	case Ed25519:
		return append(dst, k.ed[:ed25519.SeedSize]...)
	case P256:
		var buf [SecretSize]byte
		k.p256.D.FillBytes(buf[:])
		dst = append(dst, buf[:]...)
		clear(buf[:])
	}
	return dst
}

func (k *PrivateKey) Sign(rand io.Reader, msg []byte) (Signature, error) {
	var s Signature
	switch k.alg {
	case Ed25519:
		copy(s[:], ed25519.Sign(k.ed, msg))
	case P256:
		digest := sha256.Sum256(msg)
		r, sv, err := k.signP256(rand, digest[:])
		if err != nil {
			return s, err
		}
		if sv.Cmp(p256Half) > 0 {
			sv.Sub(elliptic.P256().Params().N, sv)
		}
		r.FillBytes(s[:p256CoordSize])
		sv.FillBytes(s[p256CoordSize:])
	default:
		return s, ErrAlg
	}
	if !k.pub.Verify(msg, &s) {
		return Signature{}, ErrSecret
	}
	return s, nil
}

func (k *PrivateKey) signP256(rand io.Reader, digest []byte) (*big.Int, *big.Int, error) {
	if rand != nil {
		return ecdsa.Sign(rand, k.p256, digest)
	}
	der, err := k.p256.Sign(nil, digest, crypto.SHA256)
	if err != nil {
		return nil, nil, err
	}
	var v struct{ R, S *big.Int }
	if rest, err := asn1.Unmarshal(der, &v); err != nil || len(rest) != 0 {
		return nil, nil, ErrSecret
	}
	return v.R, v.S, nil
}

func (k *PrivateKey) Wipe() {
	clear(k.ed)
	if k.p256 != nil && k.p256.D != nil {
		clear(k.p256.D.Bits())
		k.p256.D.SetInt64(0)
	}
	k.alg, k.ed, k.p256 = 0, nil, nil
}
