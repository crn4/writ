package draft

import (
	"bytes"
	"errors"
	"io"
	"slices"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const version = 1

var (
	ErrFormat    = errors.New("draft: malformed draft")
	ErrSlots     = errors.New("draft: signer slots do not match the operation")
	ErrNotSlot   = errors.New("draft: the key signs no slot of this operation")
	ErrSigned    = errors.New("draft: already signed by this key")
	ErrRootOnly  = errors.New("draft: root signatures only for a root operation")
	ErrMissing   = errors.New("draft: signatures missing")
	ErrEnough    = errors.New("draft: the root threshold is already signed")
	ErrSignature = errors.New("draft: the signature does not verify")
)

type Draft struct {
	Op    op.Op
	raw   []byte
	slots []op.KeyID
	sigs  []*sig.Signature
	root  []op.RootSig
}

func New(o *op.Op, replaced op.KeyID, lim *op.Limits) (*Draft, error) {
	raw := o.Append(nil)
	d := &Draft{raw: raw}
	if err := d.Op.Decode(raw, lim); err != nil {
		return nil, err
	}
	d.slots = d.Op.AppendSigners(nil, replaced)
	if len(d.slots) != d.Op.Roles() {
		return nil, ErrSlots
	}
	d.sigs = make([]*sig.Signature, len(d.slots))
	return d, nil
}

func (d *Draft) Slots() []op.KeyID {
	return d.slots
}

func (d *Draft) Signed(i int) bool {
	return d.sigs[i] != nil
}

func (d *Draft) RootSigs() []op.RootSig {
	return d.root
}

func (d *Draft) Message() []byte {
	return op.AppendSigned(nil, &d.Op)
}

func (d *Draft) Sign(k *sig.PrivateKey, rand io.Reader) (int, error) {
	pub := k.Public()
	id, err := op.NewPubKey(pub.Alg(), pub.AppendBytes(nil))
	if err != nil {
		return 0, err
	}
	i := slices.Index(d.slots, id.ID())
	if i < 0 {
		return 0, ErrNotSlot
	}
	if d.sigs[i] != nil {
		return 0, ErrSigned
	}
	s, err := k.Sign(rand, d.Message())
	if err != nil {
		return 0, err
	}
	d.sigs[i] = &s
	return i, nil
}

func (d *Draft) SignRoot(k *sig.PrivateKey, index uint8, threshold int, rand io.Reader) error {
	if !d.Op.Author.IsRoot() {
		return ErrRootOnly
	}
	if len(d.root) >= threshold {
		return ErrEnough
	}
	if index >= op.MaxSignatures {
		return ErrFormat
	}
	at, found := slices.BinarySearchFunc(d.root, index, func(r op.RootSig, i uint8) int { return int(r.Index) - int(i) })
	if found {
		return ErrSigned
	}
	s, err := k.Sign(rand, d.Message())
	if err != nil {
		return err
	}
	d.root = slices.Insert(d.root, at, op.RootSig{Index: index, Sig: &s})
	return nil
}

func (d *Draft) Complete(threshold int) bool {
	if d.Op.Author.IsRoot() && len(d.root) != threshold {
		return false
	}
	return !slices.Contains(d.sigs, nil)
}

func (d *Draft) AppendEnvelope(dst []byte, threshold int) ([]byte, error) {
	if !d.Complete(threshold) {
		return nil, ErrMissing
	}
	return op.AppendEnvelope(dst, &d.Op, d.root, d.sigs), nil
}

func (d *Draft) EnvelopeSize(rootKeys, threshold int) int {
	var blank sig.Signature
	sigs := make([]*sig.Signature, len(d.slots))
	for i := range sigs {
		sigs[i] = &blank
	}
	var root []op.RootSig
	if d.Op.Author.IsRoot() {
		root = slices.Clone(d.root)
		for i := min(rootKeys, op.MaxSignatures) - 1; i >= 0 && len(root) < threshold; i-- {
			if !slices.ContainsFunc(d.root, func(r op.RootSig) bool { return int(r.Index) == i }) {
				root = append(root, op.RootSig{Index: uint8(i), Sig: &blank})
			}
		}
	}
	return len(op.AppendEnvelope(nil, &d.Op, root, sigs))
}

func (d *Draft) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 5)
	dst = codec.AppendUint(dst, version)
	dst = codec.AppendBytes(dst, d.raw)
	dst = codec.AppendArray(dst, uint64(len(d.slots)))
	for _, id := range d.slots {
		dst = id.Append(dst)
	}
	dst = codec.AppendArray(dst, uint64(len(d.sigs)))
	for _, s := range d.sigs {
		if s == nil {
			dst = codec.AppendNull(dst)
		} else {
			dst = codec.AppendBytes(dst, s[:])
		}
	}
	dst = codec.AppendArray(dst, uint64(len(d.root)))
	for _, r := range d.root {
		dst = codec.AppendArray(dst, 2)
		dst = codec.AppendUint(dst, uint64(r.Index))
		dst = codec.AppendBytes(dst, r.Sig[:])
	}
	return dst
}

func Decode(b []byte, lim *op.Limits) (*Draft, error) {
	c := codec.NewDecoder(b)
	if c.ArrayOf(5) != nil {
		return nil, ErrFormat
	}
	if v, err := c.Uint(); err != nil || v != version {
		return nil, ErrFormat
	}
	raw, err := c.Bytes()
	if err != nil {
		return nil, ErrFormat
	}
	var o op.Op
	if err := o.Decode(raw, lim); err != nil {
		return nil, err
	}
	n, err := c.Array()
	if err != nil || n != o.Roles() {
		return nil, ErrSlots
	}
	slots := make([]op.KeyID, n)
	for i := range slots {
		if c.FixedBytes(slots[i][:]) != nil {
			return nil, ErrFormat
		}
	}
	var replaced op.KeyID
	if o.Kind == op.KindEnroll && o.Body.Enroll.HasReplace && o.Body.Enroll.Replace.Transfer {
		replaced = slots[n-1]
	}
	d, err := New(&o, replaced, lim)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(d.raw, raw) || !slices.Equal(d.slots, slots) {
		return nil, ErrSlots
	}
	if n, err := c.Array(); err != nil || n != len(d.sigs) {
		return nil, ErrFormat
	}
	for i := range d.sigs {
		if c.Null() {
			continue
		}
		s := new(sig.Signature)
		if c.FixedBytes(s[:]) != nil {
			return nil, ErrFormat
		}
		d.sigs[i] = s
	}
	n, err = c.Array()
	if err != nil || n > op.MaxSignatures || (n > 0 && !d.Op.Author.IsRoot()) {
		return nil, ErrFormat
	}
	for i := range n {
		if c.ArrayOf(2) != nil {
			return nil, ErrFormat
		}
		idx, err := c.Uint()
		if err != nil || idx >= op.MaxSignatures || (i > 0 && uint8(idx) <= d.root[i-1].Index) {
			return nil, ErrFormat
		}
		s := new(sig.Signature)
		if c.FixedBytes(s[:]) != nil {
			return nil, ErrFormat
		}
		d.root = append(d.root, op.RootSig{Index: uint8(idx), Sig: s})
	}
	if c.Done() != nil {
		return nil, ErrFormat
	}
	return d, nil
}

func (d *Draft) Add(key op.PubKey, s *sig.Signature) error {
	i := slices.Index(d.slots, key.ID())
	if i < 0 {
		return ErrNotSlot
	}
	if d.sigs[i] != nil {
		return ErrSigned
	}
	pub, err := sig.ParsePublicKey(key.Alg, key.Bytes)
	if err != nil {
		return err
	}
	if !pub.Verify(d.Message(), s) {
		return ErrSignature
	}
	c := *s
	d.sigs[i] = &c
	return nil
}
