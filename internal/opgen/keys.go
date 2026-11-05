package opgen

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

type Key struct {
	Name string
	Pub  op.PubKey
	ID   op.KeyID
	ed   ed25519.PrivateKey
	p256 *sig.PrivateKey
}

func (k *Key) Sign(msg []byte) sig.Signature {
	if k.p256 == nil {
		var s sig.Signature
		copy(s[:], ed25519.Sign(k.ed, msg))
		return s
	}
	s, err := k.p256.Sign(nil, msg)
	if err != nil {
		panic("opgen: P-256 signing failed")
	}
	return s
}

type Keys struct {
	m map[string]*Key
}

func NewKeys() *Keys {
	return &Keys{m: make(map[string]*Key)}
}

func secret(name string, i uint32) [32]byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], i)
	h := sha256.New()
	h.Write([]byte("writ/opgen/key\x00"))
	h.Write([]byte(name))
	h.Write(b[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func (ks *Keys) Get(name string) *Key {
	if k, ok := ks.m[name]; ok {
		return k
	}
	return ks.Ed25519(name)
}

func (ks *Keys) Ed25519(name string) *Key {
	if k, ok := ks.m[name]; ok {
		return k
	}
	k := NewEd25519(name)
	ks.m[name] = k
	return k
}

func (ks *Keys) P256(name string) *Key {
	if k, ok := ks.m[name]; ok {
		return k
	}
	k := NewP256(name)
	ks.m[name] = k
	return k
}

func NewEd25519(name string) *Key {
	seed := secret(name, 0)
	k := &Key{Name: name, ed: ed25519.NewKeyFromSeed(seed[:])}
	k.Pub = op.PubKey{Alg: sig.Ed25519, Bytes: k.ed.Public().(ed25519.PublicKey)}
	k.ID = k.Pub.ID()
	return k
}

func NewP256(name string) *Key {
	for i := uint32(0); ; i++ {
		s := secret(name, i)
		p, err := sig.NewPrivateKey(sig.P256, s[:])
		if err != nil {
			continue
		}
		pub := p.Public()
		k := &Key{Name: name, p256: &p}
		k.Pub = op.PubKey{Alg: sig.P256, Bytes: pub.AppendBytes(nil)}
		k.ID = k.Pub.ID()
		return k
	}
}
