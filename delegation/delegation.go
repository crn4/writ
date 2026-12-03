package delegation

import (
	"bytes"
	"errors"
	"io"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	IntroduceSize      = 512
	IntroduceMagicSize = 4
	CookieSize         = 16
	NonceSize          = 16
	MinSize            = 213
	MaxSize            = IntroduceSize - IntroduceMagicSize - op.KeyIDSize - CookieSize - NonceSize - sig.SignatureSize
	MaxLabel           = 64
	MaxLifetime        = 24 * 3600
	fields             = 8
)

var (
	ErrSize      = errors.New("delegation: larger than the introduce budget")
	ErrValue     = errors.New("delegation: value out of range")
	ErrLabel     = errors.New("delegation: label is not printable ASCII of at most 64 bytes")
	ErrKey       = errors.New("delegation: the signing key is not the pool key")
	ErrSignature = errors.New("delegation: bad signature")
)

var domain = [...]byte{'w', 'r', 'i', 't', '/', 'd', 'e', 'l', 'e', 'g', 'a', 't', 'i', 'o', 'n', 0}

type Delegation struct {
	ChainID     []byte
	Pool        op.PubKey
	Member      op.PubKey
	WireGuard   [op.WireGuardKeySize]byte
	NotAfter    uint64
	TrustHeight uint64
	TrustHash   [32]byte
	Label       []byte
	Signature   sig.Signature
}

func (d *Delegation) appendBody(dst []byte) []byte {
	dst = codec.AppendArray(dst, fields)
	dst = codec.AppendBytes(dst, d.ChainID)
	dst = d.Pool.Append(dst)
	dst = d.Member.Append(dst)
	dst = codec.AppendBytes(dst, d.WireGuard[:])
	dst = codec.AppendUint(dst, d.NotAfter)
	dst = codec.AppendUint(dst, d.TrustHeight)
	dst = codec.AppendBytes(dst, d.TrustHash[:])
	return codec.AppendLabel(dst, d.Label)
}

func (d *Delegation) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = d.appendBody(dst)
	return codec.AppendBytes(dst, d.Signature[:])
}

func (d *Delegation) AppendSigned(dst []byte) []byte {
	return d.appendBody(append(dst, domain[:]...))
}

func (d *Delegation) Sign(key *sig.PrivateKey, rand io.Reader) error {
	pub := key.Public()
	if key.Alg() != d.Pool.Alg || !bytes.Equal(pub.AppendBytes(nil), d.Pool.Bytes) {
		return ErrKey
	}
	var probe Delegation
	if err := probe.Decode(d.Append(nil)); err != nil {
		return err
	}
	var buf [len(domain) + MaxSize]byte
	s, err := key.Sign(rand, d.AppendSigned(buf[:0]))
	if err != nil {
		return err
	}
	d.Signature = s
	return nil
}

func (d *Delegation) Verify() error {
	pool, err := sig.ParsePublicKey(d.Pool.Alg, d.Pool.Bytes)
	if err != nil {
		return err
	}
	if _, err := sig.ParsePublicKey(d.Member.Alg, d.Member.Bytes); err != nil {
		return err
	}
	var buf [len(domain) + MaxSize]byte
	if !pool.Verify(d.AppendSigned(buf[:0]), &d.Signature) {
		return ErrSignature
	}
	return nil
}

func (d *Delegation) Decode(b []byte) error {
	if len(b) > MaxSize {
		return ErrSize
	}
	c := codec.NewDecoder(b)
	if err := c.ArrayOf(2); err != nil {
		return err
	}
	if err := d.decode(&c); err != nil {
		return err
	}
	if err := c.FixedBytes(d.Signature[:]); err != nil {
		return err
	}
	return c.Done()
}

func (d *Delegation) decode(c *codec.Decoder) error {
	if err := c.ArrayOf(fields); err != nil {
		return err
	}
	var err error
	if d.ChainID, err = c.Bytes(); err != nil {
		return err
	}
	if len(d.ChainID) == 0 || len(d.ChainID) > op.MaxChainID {
		return ErrValue
	}
	if d.Pool, err = op.DecodePubKey(c); err != nil {
		return err
	}
	if d.Member, err = op.DecodePubKey(c); err != nil {
		return err
	}
	if d.Member.Alg == d.Pool.Alg && bytes.Equal(d.Member.Bytes, d.Pool.Bytes) {
		return ErrValue
	}
	if err := c.FixedBytes(d.WireGuard[:]); err != nil {
		return err
	}
	if d.WireGuard == [op.WireGuardKeySize]byte{} {
		return ErrValue
	}
	if d.NotAfter, err = c.Uint(); err != nil {
		return err
	}
	if d.TrustHeight, err = c.Uint(); err != nil {
		return err
	}
	if d.NotAfter == 0 || d.TrustHeight == 0 {
		return ErrValue
	}
	if err := c.FixedBytes(d.TrustHash[:]); err != nil {
		return err
	}
	if d.Label, err = c.Text(); err != nil {
		return err
	}
	if !ValidLabel(d.Label) {
		return ErrLabel
	}
	return nil
}

func ValidLabel(b []byte) bool {
	if len(b) > MaxLabel {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
