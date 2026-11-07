package op

import (
	"bytes"
	"math"
	"slices"

	"github.com/crn4/writ/codec"
)

type Limits struct {
	MaxList      int
	MaxPathDepth int
}

var unlimited = Limits{MaxList: math.MaxInt, MaxPathDepth: math.MaxInt}

type shape uint8

const (
	ordered shape = iota
	orderedNonEmpty
	set
	setNonEmpty
)

type elem uint8

const (
	elemPath elem = iota
	elemAreaItem
	elemCap
	elemPortRange
	elemPrefix
	elemFactRef
	elemEraRef
	elemPubKey
	elemAnchor
	elemValidator
	elemAddress
)

type List struct {
	raw []byte
	n   int
}

type (
	Area       struct{ List }
	Caps       struct{ List }
	Paths      struct{ List }
	PortRanges struct{ List }
	Prefixes   struct{ List }
	FactRefs   struct{ List }
	EraRefs    struct{ List }
	PubKeys    struct{ List }
	Anchors    struct{ List }
	Validators struct{ List }
	Addresses  struct{ List }
)

func (l List) Len() int {
	return l.n
}

func (l List) Bytes() []byte {
	if l.raw == nil {
		return emptyList[:]
	}
	return l.raw
}

var emptyList = [1]byte{0x80}

func (l List) Append(dst []byte) []byte {
	if l.raw == nil {
		return codec.AppendArray(dst, 0)
	}
	return append(dst, l.raw...)
}

func (l List) Cursor() Cursor {
	c := Cursor{d: codec.NewDecoder(l.raw), left: l.n}
	if l.raw != nil {
		_, _ = c.d.Array()
	}
	return c
}

func (l *List) decode(d *codec.Decoder, lim *Limits, e elem, sh shape) error {
	start := d.Offset()
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n > lim.MaxList {
		return ErrTooLong
	}
	if n == 0 && (sh == orderedNonEmpty || sh == setNonEmpty) {
		return ErrEmpty
	}
	var prev []byte
	for range n {
		from := d.Offset()
		if err := decodeElem(d, lim, e); err != nil {
			return err
		}
		cur := d.Since(from)
		if (sh == set || sh == setNonEmpty) && prev != nil && bytes.Compare(prev, cur) >= 0 {
			return ErrUnordered
		}
		prev = cur
	}
	l.raw, l.n = d.Since(start), n
	return nil
}

func decodeElem(d *codec.Decoder, lim *Limits, e elem) error {
	switch e {
	case elemPath:
		var v Path
		return v.decode(d, lim)
	case elemAreaItem:
		var v AreaItem
		return v.decode(d, lim)
	case elemCap:
		var v Cap
		return v.decode(d, lim)
	case elemPortRange:
		var v PortRange
		return v.decode(d, lim)
	case elemPrefix:
		var v Prefix
		return v.decode(d, lim)
	case elemFactRef:
		var v FactRef
		return v.decode(d, lim)
	case elemEraRef:
		var v EraRef
		return v.decode(d, lim)
	case elemPubKey:
		var v PubKey
		return v.decode(d, lim)
	case elemAnchor:
		var v Anchor
		return v.decode(d, lim)
	case elemValidator:
		var v ValidatorKey
		return v.decode(d, lim)
	case elemAddress:
		var v Address
		return v.decode(d, lim)
	}
	return ErrValue
}

type Cursor struct {
	d    codec.Decoder
	left int
}

func (c *Cursor) Next() bool {
	if c.left == 0 {
		return false
	}
	c.left--
	return true
}

func (c *Cursor) Path() (v Path)                 { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) AreaItem() (v AreaItem)         { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) Cap() (v Cap)                   { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) PortRange() (v PortRange)       { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) Prefix() (v Prefix)             { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) FactRef() (v FactRef)           { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) EraRef() (v EraRef)             { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) PubKey() (v PubKey)             { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) Anchor() (v Anchor)             { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) ValidatorKey() (v ValidatorKey) { _ = v.decode(&c.d, &unlimited); return }
func (c *Cursor) Address() (v Address)           { _ = v.decode(&c.d, &unlimited); return }

type appender interface {
	Append(dst []byte) []byte
}

func build[T appender](e elem, sh shape, items []T) (List, error) {
	encoded := make([][]byte, len(items))
	for i, it := range items {
		encoded[i] = it.Append(nil)
	}
	if sh == set || sh == setNonEmpty {
		slices.SortFunc(encoded, bytes.Compare)
	}
	raw := codec.AppendArray(nil, uint64(len(items)))
	for _, b := range encoded {
		raw = append(raw, b...)
	}
	d := codec.NewDecoder(raw)
	var l List
	if err := l.decode(&d, &unlimited, e, sh); err != nil {
		return List{}, err
	}
	return l, d.Done()
}

func parse(raw []byte, e elem, sh shape) (List, error) {
	d := codec.NewDecoder(raw)
	var l List
	if err := l.decode(&d, &unlimited, e, sh); err != nil {
		return List{}, err
	}
	return l, d.Done()
}

func NewArea(items ...AreaItem) (Area, error) {
	l, err := build(elemAreaItem, setNonEmpty, items)
	return Area{l}, err
}

func NewCaps(items ...Cap) (Caps, error) {
	l, err := build(elemCap, set, items)
	if err == nil {
		err = oneCapPerAction(Caps{l})
	}
	return Caps{l}, err
}

func NewPaths(items ...Path) (Paths, error) {
	l, err := build(elemPath, set, items)
	return Paths{l}, err
}

func NewPortRanges(items ...PortRange) (PortRanges, error) {
	l, err := build(elemPortRange, set, items)
	return PortRanges{l}, err
}

func NewPrefixes(items ...Prefix) (Prefixes, error) {
	l, err := build(elemPrefix, set, items)
	return Prefixes{l}, err
}

func NewFactRefs(items ...FactRef) (FactRefs, error) {
	l, err := build(elemFactRef, set, items)
	return FactRefs{l}, err
}

func NewEraRefs(items ...EraRef) (EraRefs, error) {
	l, err := build(elemEraRef, set, items)
	return EraRefs{l}, err
}

func NewPubKeys(items ...PubKey) (PubKeys, error) {
	l, err := build(elemPubKey, ordered, items)
	return PubKeys{l}, err
}

func NewAnchors(items ...Anchor) (Anchors, error) {
	l, err := build(elemAnchor, set, items)
	return Anchors{l}, err
}

func NewValidators(items ...ValidatorKey) (Validators, error) {
	l, err := build(elemValidator, set, items)
	return Validators{l}, err
}

func NewAddresses(items ...Address) (Addresses, error) {
	l, err := build(elemAddress, set, items)
	if err == nil && l.n > MaxDNS {
		err = ErrTooLong
	}
	return Addresses{l}, err
}
