package anchortls

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"slices"
	"time"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const (
	version = 1
	domain  = "writ/tls\x00"
)

var (
	ErrCert    = errors.New("anchortls: not an anchor certificate")
	ErrBinding = errors.New("anchortls: malformed binding")
	ErrChain   = errors.New("anchortls: binding of another chain")
	ErrAnchor  = errors.New("anchortls: not signed by an anchor of the set")
	ErrExpired = errors.New("anchortls: the binding has expired")
)

var extension = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 2087342171, 1}

type Binding struct {
	ChainID  []byte
	Anchor   op.KeyID
	Key      [32]byte
	NotAfter uint64
	Sig      sig.Signature
}

func (b *Binding) message(dst []byte) []byte {
	dst = append(dst, domain...)
	dst = codec.AppendBytes(dst, b.ChainID)
	dst = append(dst, b.Anchor[:]...)
	dst = append(dst, b.Key[:]...)
	return codec.AppendUint(dst, b.NotAfter)
}

func (b *Binding) Append(dst []byte) []byte {
	dst = codec.AppendUint(codec.AppendArray(dst, 6), version)
	dst = codec.AppendBytes(dst, b.ChainID)
	dst = codec.AppendBytes(dst, b.Anchor[:])
	dst = codec.AppendBytes(dst, b.Key[:])
	dst = codec.AppendUint(dst, b.NotAfter)
	return codec.AppendBytes(dst, b.Sig[:])
}

func Decode(raw []byte) (Binding, error) {
	var b Binding
	d := codec.NewDecoder(raw)
	if d.ArrayOf(6) != nil {
		return b, ErrBinding
	}
	if v, err := d.Uint(); err != nil || v != version {
		return b, ErrBinding
	}
	chain, err := d.Bytes()
	if err != nil || len(chain) == 0 || len(chain) > 64 {
		return b, ErrBinding
	}
	b.ChainID = bytes.Clone(chain)
	if d.FixedBytes(b.Anchor[:]) != nil || d.FixedBytes(b.Key[:]) != nil {
		return b, ErrBinding
	}
	if b.NotAfter, err = d.Uint(); err != nil || d.FixedBytes(b.Sig[:]) != nil || d.Done() != nil {
		return b, ErrBinding
	}
	return b, nil
}

func keyHash(spki []byte) [32]byte { return sha256.Sum256(spki) }

func New(anchor *sig.PrivateKey, id op.KeyID, chainID []byte, now, notAfter time.Time, random io.Reader) (tls.Certificate, error) {
	pub, priv, err := ed25519.GenerateKey(random)
	if err != nil {
		return tls.Certificate{}, err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return tls.Certificate{}, err
	}
	b := Binding{ChainID: chainID, Anchor: id, Key: keyHash(spki), NotAfter: uint64(notAfter.Unix())}
	if b.Sig, err = anchor.Sign(random, b.message(nil)); err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(random, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:    serial,
		Subject:         pkix.Name{CommonName: "writ anchor"},
		NotBefore:       now.Add(-time.Hour),
		NotAfter:        notAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		ExtraExtensions: []pkix.Extension{{Id: extension, Value: b.Append(nil)}},
	}
	der, err := x509.CreateCertificate(random, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

func Bound(cert *x509.Certificate) (Binding, error) {
	if _, ok := cert.PublicKey.(ed25519.PublicKey); !ok {
		return Binding{}, ErrCert
	}
	var raw []byte
	for _, e := range cert.Extensions {
		if e.Id.Equal(extension) {
			if raw != nil {
				return Binding{}, ErrCert
			}
			raw = e.Value
		}
	}
	if raw == nil {
		return Binding{}, ErrCert
	}
	b, err := Decode(raw)
	if err != nil {
		return Binding{}, err
	}
	if keyHash(cert.RawSubjectPublicKeyInfo) != b.Key {
		return Binding{}, ErrCert
	}
	return b, nil
}

func Verify(cert *x509.Certificate, chainID []byte, anchors []fresh.Anchor, now time.Time) error {
	b, err := Bound(cert)
	if err != nil {
		return err
	}
	if !bytes.Equal(b.ChainID, chainID) {
		return ErrChain
	}
	for i := range anchors {
		if anchors[i].ID != b.Anchor {
			continue
		}
		if !anchors[i].Key.Verify(b.message(nil), &b.Sig) {
			return ErrAnchor
		}
		if uint64(now.Unix()) >= b.NotAfter {
			return ErrExpired
		}
		return nil
	}
	return ErrAnchor
}

func Client(chainID []byte, anchors func() ([]fresh.Anchor, error), now func() time.Time) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return ErrCert
			}
			set, err := anchors()
			if err != nil {
				return err
			}
			return Verify(cs.PeerCertificates[0], chainID, set, now())
		},
	}
}

func Server(get func() *tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return get(), nil
		},
	}
}

func EncodePEM(c *tls.Certificate) ([]byte, []byte, error) {
	key, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}), nil
}

func DecodePEM(cert, key []byte) (tls.Certificate, error) {
	c, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	if c.Leaf == nil {
		if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
			return tls.Certificate{}, err
		}
	}
	return c, nil
}

func Anchors(s *state.State) ([]fresh.Anchor, error) {
	var out []fresh.Anchor
	for _, a := range s.Control().Anchors {
		k := s.Key(a.Freshness)
		p, err := sig.ParsePublicKey(k.Alg, k.Raw())
		if err != nil {
			return nil, ErrAnchor
		}
		out = append(out, fresh.Anchor{ID: k.ID, Key: p})
	}
	return out, nil
}

func Signers(s *state.State, anchors []state.Anchor) ([]fresh.Signer, bool) {
	out := make([]fresh.Signer, 0, len(anchors))
	for _, a := range anchors {
		k := s.Key(a.Freshness)
		p, err := sig.ParsePublicKey(k.Alg, k.Raw())
		if err != nil {
			return nil, false
		}
		out = append(out, fresh.Signer{Anchor: fresh.Anchor{ID: k.ID, Key: p}, Power: 1})
	}
	return out, len(out) > 0
}

func Pinned(keys []genesis.Key) ([]fresh.Anchor, error) {
	out := make([]fresh.Anchor, 0, len(keys))
	for _, k := range keys {
		pk, err := k.PubKey()
		if err != nil {
			return nil, err
		}
		p, err := sig.ParsePublicKey(pk.Alg, pk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, fresh.Anchor{ID: pk.ID(), Key: p})
	}
	return out, nil
}

func With(set, pinned []fresh.Anchor) []fresh.Anchor {
	out := slices.Clip(set)
	for _, p := range pinned {
		if !slices.ContainsFunc(set, func(a fresh.Anchor) bool { return a.ID == p.ID }) {
			out = append(out, p)
		}
	}
	return out
}
