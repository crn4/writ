package op

import (
	"crypto/sha256"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/sig"
)

const (
	MaxSignatures = 32
	MaxChainID    = 50
)

var signDomain = [...]byte{'w', 'r', 'i', 't', '/', 'o', 'p', 0}

type RootSig struct {
	Index uint8
	Sig   *sig.Signature
}

type Op struct {
	ChainID  []byte
	Author   KeyID
	HasEra   bool
	Era      EraRef
	Counter  uint64
	NotAfter uint64
	Kind     Kind
	Body     Body
}

type Envelope struct {
	Op       Op
	signed   []byte
	rootSigs [MaxSignatures]RootSig
	nRoot    int
	sigs     [MaxSignatures]*sig.Signature
	nSigs    int
}

func (e *Envelope) RootSigs() []RootSig {
	return e.rootSigs[:e.nRoot]
}

func (e *Envelope) Sigs() []*sig.Signature {
	return e.sigs[:e.nSigs]
}

func (e *Envelope) AppendSigned(dst []byte) []byte {
	return append(append(dst, signDomain[:]...), e.signed...)
}

func (e *Envelope) ID(scratch []byte) ([sha256.Size]byte, []byte) {
	scratch = e.AppendSigned(scratch[:0])
	return sha256.Sum256(scratch), scratch
}

func (e *Envelope) Decode(b []byte, lim *Limits) error {
	e.signed, e.nRoot, e.nSigs = nil, 0, 0
	d := codec.NewDecoder(b)
	if err := d.ArrayOf(3); err != nil {
		return err
	}
	start := d.Offset()
	if err := e.Op.decode(&d, lim); err != nil {
		return err
	}
	e.signed = d.Since(start)
	if err := e.decodeRootSigs(&d); err != nil {
		return err
	}
	if err := e.decodeSigs(&d); err != nil {
		return err
	}
	return d.Done()
}

func (o *Op) decode(d *codec.Decoder, lim *Limits) error {
	o.ChainID, o.Author, o.HasEra, o.Era, o.Counter, o.NotAfter, o.Kind = nil, KeyID{}, false, EraRef{}, 0, 0, 0
	if err := d.ArrayOf(7); err != nil {
		return err
	}
	var err error
	if o.ChainID, err = d.Bytes(); err != nil {
		return err
	}
	if len(o.ChainID) == 0 || len(o.ChainID) > MaxChainID {
		return ErrValue
	}
	if err := decodeAuthor(d, &o.Author); err != nil {
		return err
	}
	o.HasEra = !d.Null()
	if o.HasEra {
		if o.Author.IsRoot() {
			return ErrValue
		}
		if err := o.Era.decode(d, lim); err != nil {
			return err
		}
	}
	noCounter := d.Null()
	if !noCounter {
		c, err := d.Uint32()
		if err != nil {
			return err
		}
		o.Counter = uint64(c)
	}
	if err := decodeUint64(d, &o.NotAfter); err != nil {
		return err
	}
	kind, err := d.Uint()
	if err != nil {
		return err
	}
	o.Kind = Kind(kind)
	if kind > 0xff || !o.Kind.Valid() {
		return ErrValue
	}
	if noCounter != o.Kind.IsRevoke() || (!noCounter && o.Counter == 0) {
		return ErrValue
	}
	return o.Body.decode(d, lim, o.Kind)
}

func (o *Op) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 7)
	dst = codec.AppendBytes(dst, o.ChainID)
	dst = appendAuthor(dst, o.Author)
	if o.HasEra {
		dst = o.Era.Append(dst)
	} else {
		dst = codec.AppendNull(dst)
	}
	if o.Kind.IsRevoke() {
		dst = codec.AppendNull(dst)
	} else {
		dst = codec.AppendUint(dst, o.Counter)
	}
	dst = codec.AppendUint(dst, o.NotAfter)
	dst = codec.AppendUint(dst, uint64(o.Kind))
	return o.Body.append(dst, o.Kind)
}

func (o *Op) Roles() int {
	n := o.Body.cosigners(o.Kind)
	if !o.Author.IsRoot() {
		n++
	}
	return n
}

func (o *Op) AppendIntroduced(dst []PubKey) []PubKey {
	b := &o.Body
	switch o.Kind {
	case KindGrant:
		dst = append(dst, b.Grant.Subject)
	case KindRotate:
		dst = append(dst, b.Rotate.New)
	case KindInvite:
		dst = append(dst, b.Invite.Key)
	case KindPool:
		dst = append(dst, b.Pool.Key)
	case KindEnroll:
		dst = append(dst, b.Enroll.Node)
	case KindAnchorSet:
		for c := b.AnchorSet.Add.Cursor(); c.Next(); {
			dst = append(dst, c.Anchor().Freshness)
		}
	case KindRootKeys:
		for c := b.RootKeys.Keys.Cursor(); c.Next(); {
			dst = append(dst, c.PubKey())
		}
	}
	return dst
}

func (o *Op) AppendSigners(dst []KeyID, replaced KeyID) []KeyID {
	if !o.Author.IsRoot() {
		dst = append(dst, o.Author)
	}
	b := &o.Body
	switch o.Kind {
	case KindGrant:
		dst = append(dst, b.Grant.Subject.ID())
	case KindRotate:
		dst = append(dst, b.Rotate.New.ID())
	case KindInvite:
		dst = append(dst, b.Invite.Key.ID())
	case KindPool:
		dst = append(dst, b.Pool.Key.ID())
	case KindEnroll:
		dst = append(dst, b.Enroll.Node.ID())
		if b.Enroll.HasReplace && b.Enroll.Replace.Transfer {
			dst = append(dst, replaced)
		}
	case KindAnchorSet:
		for c := b.AnchorSet.Add.Cursor(); c.Next(); {
			a := c.Anchor()
			dst = append(dst, a.Freshness.ID())
		}
	case KindRootKeys:
		for c := b.RootKeys.Keys.Cursor(); c.Next(); {
			k := c.PubKey()
			dst = append(dst, k.ID())
		}
	}
	return dst
}

func PeekRevoke(b []byte) (bool, error) {
	d := codec.NewDecoder(b)
	if err := d.ArrayOf(3); err != nil {
		return false, err
	}
	if err := d.ArrayOf(7); err != nil {
		return false, err
	}
	if _, err := d.Bytes(); err != nil {
		return false, err
	}
	var author KeyID
	if err := decodeAuthor(&d, &author); err != nil {
		return false, err
	}
	if !d.Null() {
		var era EraRef
		if err := era.decode(&d, &unlimited); err != nil {
			return false, err
		}
	}
	return d.Null(), nil
}

func PeekRoot(b []byte) (bool, uint64, error) {
	d := codec.NewDecoder(b)
	if err := d.ArrayOf(3); err != nil {
		return false, 0, err
	}
	if err := d.ArrayOf(7); err != nil {
		return false, 0, err
	}
	if _, err := d.Bytes(); err != nil {
		return false, 0, err
	}
	var author KeyID
	if err := decodeAuthor(&d, &author); err != nil {
		return false, 0, err
	}
	if !d.Null() {
		var era EraRef
		if err := era.decode(&d, &unlimited); err != nil {
			return false, 0, err
		}
	}
	if d.Null() {
		return author.IsRoot(), 0, nil
	}
	c, err := d.Uint32()
	return author.IsRoot(), uint64(c), err
}

func (o *Op) Decode(b []byte, lim *Limits) error {
	d := codec.NewDecoder(b)
	if err := o.decode(&d, lim); err != nil {
		return err
	}
	return d.Done()
}

func AppendSigned(dst []byte, o *Op) []byte {
	return o.Append(append(dst, signDomain[:]...))
}

func (e *Envelope) decodeRootSigs(d *codec.Decoder) error {
	e.nRoot = 0
	if d.Null() {
		if e.Op.Author.IsRoot() {
			return ErrValue
		}
		return nil
	}
	if !e.Op.Author.IsRoot() {
		return ErrValue
	}
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrEmpty
	}
	if n > MaxSignatures {
		return ErrTooLong
	}
	for i := range n {
		if err := d.ArrayOf(2); err != nil {
			return err
		}
		idx, err := d.Uint()
		if err != nil {
			return err
		}
		if idx >= MaxSignatures {
			return ErrValue
		}
		if i > 0 && uint8(idx) <= e.rootSigs[i-1].Index {
			return ErrUnordered
		}
		s, err := decodeSignature(d)
		if err != nil {
			return err
		}
		e.rootSigs[i] = RootSig{Index: uint8(idx), Sig: s}
	}
	e.nRoot = n
	return nil
}

func (e *Envelope) decodeSigs(d *codec.Decoder) error {
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n != e.Op.Roles() {
		return ErrValue
	}
	if n > MaxSignatures {
		return ErrTooLong
	}
	for i := range n {
		if e.sigs[i], err = decodeSignature(d); err != nil {
			return err
		}
	}
	e.nSigs = n
	return nil
}

func decodeSignature(d *codec.Decoder) (*sig.Signature, error) {
	b, err := d.Bytes()
	if err != nil {
		return nil, err
	}
	if len(b) != sig.SignatureSize {
		return nil, ErrValue
	}
	return (*sig.Signature)(b), nil
}

func AppendEnvelope(dst []byte, o *Op, root []RootSig, sigs []*sig.Signature) []byte {
	dst = codec.AppendArray(dst, 3)
	dst = o.Append(dst)
	if o.Author.IsRoot() {
		dst = codec.AppendArray(dst, uint64(len(root)))
		for _, r := range root {
			dst = codec.AppendArray(dst, 2)
			dst = codec.AppendUint(dst, uint64(r.Index))
			dst = codec.AppendBytes(dst, r.Sig[:])
		}
	} else {
		dst = codec.AppendNull(dst)
	}
	dst = codec.AppendArray(dst, uint64(len(sigs)))
	for _, s := range sigs {
		dst = codec.AppendBytes(dst, s[:])
	}
	return dst
}
