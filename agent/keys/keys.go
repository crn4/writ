package keys

import (
	"crypto/ecdh"
	"errors"
	"io"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const version = 1

var ErrFormat = errors.New("keys: malformed agent key file")

type Keys struct {
	Node      sig.PrivateKey
	WireGuard [32]byte
}

func Generate(rand io.Reader) (*Keys, error) {
	node, err := sig.GenerateKey(sig.Ed25519, rand)
	if err != nil {
		return nil, err
	}
	wg, err := ecdh.X25519().GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	k := &Keys{Node: node}
	copy(k.WireGuard[:], wg.Bytes())
	return k, nil
}

func (k *Keys) NodePublic() op.PubKey {
	p := k.Node.Public()
	pub, _ := op.NewPubKey(k.Node.Alg(), p.AppendBytes(nil))
	return pub
}

func (k *Keys) WireGuardPublic() [32]byte {
	var out [32]byte
	priv, err := ecdh.X25519().NewPrivateKey(k.WireGuard[:])
	if err != nil {
		return out
	}
	copy(out[:], priv.PublicKey().Bytes())
	return out
}

func (k *Keys) Append(dst []byte) []byte {
	secret := k.Node.AppendSecret(nil)
	defer clear(secret)
	dst = codec.AppendArray(dst, 4)
	dst = codec.AppendUint(dst, version)
	dst = codec.AppendUint(dst, uint64(k.Node.Alg()))
	dst = codec.AppendBytes(dst, secret)
	return codec.AppendBytes(dst, k.WireGuard[:])
}

func Parse(b []byte) (*Keys, error) {
	d := codec.NewDecoder(b)
	if err := d.ArrayOf(4); err != nil {
		return nil, ErrFormat
	}
	v, err := d.Uint()
	if err != nil || v != version {
		return nil, ErrFormat
	}
	alg, err := d.Uint()
	if err != nil || alg > 255 {
		return nil, ErrFormat
	}
	secret, err := d.Bytes()
	if err != nil {
		return nil, ErrFormat
	}
	node, err := sig.NewPrivateKey(sig.Alg(alg), secret)
	if err != nil {
		return nil, ErrFormat
	}
	k := &Keys{Node: node}
	if err := d.FixedBytes(k.WireGuard[:]); err != nil || d.Done() != nil {
		return nil, ErrFormat
	}
	if _, err := ecdh.X25519().NewPrivateKey(k.WireGuard[:]); err != nil {
		return nil, ErrFormat
	}
	return k, nil
}

func Save(path string, k *Keys) error {
	b := k.Append(nil)
	defer clear(b)
	return keyfile.Write(path, b)
}

func Load(path string) (*Keys, error) {
	b, err := keyfile.Read(path)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return Parse(b)
}
