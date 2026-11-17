package op

import (
	"bytes"

	"github.com/crn4/writ/codec"
)

var userLabel = []byte("user")

func (k *KeyID) decode(d *codec.Decoder, _ *Limits) error {
	return decodeKeyID(d, k)
}

func (k KeyID) Append(dst []byte) []byte {
	return codec.AppendBytes(dst, k[:])
}

type Path struct {
	raw []byte
}

func NewPath(labels ...string) (Path, error) {
	dst := codec.AppendArray(nil, uint64(len(labels)))
	for _, l := range labels {
		dst = codec.AppendLabel(dst, []byte(l))
	}
	d := codec.NewDecoder(dst)
	var p Path
	if err := p.decode(&d, &unlimited); err != nil {
		return Path{}, err
	}
	return p, d.Done()
}

func ParsePath(raw []byte) (Path, error) {
	d := codec.NewDecoder(raw)
	var p Path
	if err := p.decode(&d, &unlimited); err != nil {
		return Path{}, err
	}
	return p, d.Done()
}

func (p Path) Bytes() []byte {
	return p.raw
}

func (p Path) Equal(q Path) bool {
	return bytes.Equal(p.raw, q.raw)
}

func (p Path) Labels() LabelCursor {
	c := LabelCursor{d: codec.NewDecoder(p.raw)}
	c.left, _ = c.d.Array()
	return c
}

type LabelCursor struct {
	d    codec.Decoder
	left int
}

func (c *LabelCursor) Next() ([]byte, bool) {
	if c.left == 0 {
		return nil, false
	}
	c.left--
	l, _ := c.d.Label()
	return l, true
}

func (p *Path) decode(d *codec.Decoder, lim *Limits) error {
	start := d.Offset()
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrEmpty
	}
	if n > lim.MaxPathDepth {
		return ErrTooLong
	}
	for i := range n {
		l, err := d.Label()
		if err != nil {
			return err
		}
		if i == 0 && bytes.Equal(l, userLabel) {
			return ErrValue
		}
	}
	p.raw = d.Since(start)
	return nil
}

func (p Path) Append(dst []byte) []byte {
	return append(dst, p.raw...)
}

type TagKind uint8

const (
	PathTag TagKind = 0
	UserTag TagKind = 1
)

type Tag struct {
	Kind    TagKind
	Path    Path
	Subject KeyID
}

func (t *Tag) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	kind, err := d.Uint()
	if err != nil {
		return err
	}
	switch kind {
	case uint64(PathTag):
		t.Kind = PathTag
		return t.Path.decode(d, lim)
	case uint64(UserTag):
		t.Kind = UserTag
		return decodeKeyID(d, &t.Subject)
	}
	return ErrValue
}

func (t Tag) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = codec.AppendUint(dst, uint64(t.Kind))
	if t.Kind == UserTag {
		return t.Subject.Append(dst)
	}
	return t.Path.Append(dst)
}

type AreaItem struct {
	Path    Path
	Subtree bool
}

func (a *AreaItem) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	if err := a.Path.decode(d, lim); err != nil {
		return err
	}
	var err error
	a.Subtree, err = d.Bool()
	return err
}

func (a AreaItem) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = a.Path.Append(dst)
	return codec.AppendBool(dst, a.Subtree)
}

type Owner struct {
	Personal bool
	Subject  KeyID
	Area     Path
}

func (o *Owner) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	kind, err := d.Uint()
	if err != nil {
		return err
	}
	switch kind {
	case 0:
		o.Personal = true
		return decodeKeyID(d, &o.Subject)
	case 1:
		o.Personal = false
		return o.Area.decode(d, lim)
	}
	return ErrValue
}

func (o Owner) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	if o.Personal {
		return o.Subject.Append(codec.AppendUint(dst, 0))
	}
	return o.Area.Append(codec.AppendUint(dst, 1))
}

type Prefix struct {
	Addr [16]byte
	Size uint8
	Bits uint8
}

var v4InV6 = [12]byte{10: 0xff, 11: 0xff}

func (p *Prefix) decode(d *codec.Decoder, _ *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	addr, err := d.Bytes()
	if err != nil {
		return err
	}
	if len(addr) != 4 && len(addr) != 16 {
		return ErrValue
	}
	if len(addr) == 16 && [12]byte(addr[:12]) == v4InV6 {
		return ErrValue
	}
	bits, err := d.Uint()
	if err != nil {
		return err
	}
	if bits > uint64(8*len(addr)) {
		return ErrValue
	}
	p.Size, p.Bits = uint8(len(addr)), uint8(bits)
	copy(p.Addr[:], addr)
	if !p.hostBitsZero() {
		return ErrValue
	}
	return nil
}

func (p *Prefix) hostBitsZero() bool {
	full, rest := int(p.Bits)/8, p.Bits%8
	if rest != 0 {
		if p.Addr[full]&(0xff>>rest) != 0 {
			return false
		}
		full++
	}
	for _, b := range p.Addr[full:p.Size] {
		if b != 0 {
			return false
		}
	}
	return true
}

func (p Prefix) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = codec.AppendBytes(dst, p.Addr[:p.Size])
	return codec.AppendUint(dst, uint64(p.Bits))
}

type Address struct {
	Addr [16]byte
	Size uint8
}

func (a *Address) decode(d *codec.Decoder, _ *Limits) error {
	b, err := d.Bytes()
	if err != nil {
		return err
	}
	if len(b) != 4 && len(b) != 16 || len(b) == 16 && [12]byte(b[:12]) == v4InV6 {
		return ErrValue
	}
	a.Size, a.Addr = uint8(len(b)), [16]byte{}
	copy(a.Addr[:], b)
	return nil
}

func (a Address) Append(dst []byte) []byte {
	return codec.AppendBytes(dst, a.Addr[:a.Size])
}

func (a *Address) In(p *Prefix) bool {
	if a.Size != p.Size {
		return false
	}
	full, rest := int(p.Bits)/8, p.Bits%8
	if string(a.Addr[:full]) != string(p.Addr[:full]) {
		return false
	}
	return rest == 0 || (a.Addr[full]^p.Addr[full])&^(0xff>>rest) == 0
}

const (
	ProtoTCP = 6
	ProtoUDP = 17
)

type PortRange struct {
	Proto uint8
	Low   uint16
	High  uint16
}

func (r *PortRange) decode(d *codec.Decoder, _ *Limits) error {
	if err := d.ArrayOf(3); err != nil {
		return err
	}
	proto, err := d.Uint()
	if err != nil {
		return err
	}
	low, err := d.Uint()
	if err != nil {
		return err
	}
	high, err := d.Uint()
	if err != nil {
		return err
	}
	if proto > 0xff || high > 0xffff {
		return ErrValue
	}
	if proto == ProtoTCP || proto == ProtoUDP {
		if low == 0 || low > high {
			return ErrValue
		}
	} else if low != 0 || high != 0 {
		return ErrValue
	}
	r.Proto, r.Low, r.High = uint8(proto), uint16(low), uint16(high)
	return nil
}

func (r PortRange) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 3)
	dst = codec.AppendUint(dst, uint64(r.Proto))
	dst = codec.AppendUint(dst, uint64(r.Low))
	return codec.AppendUint(dst, uint64(r.High))
}

type Action uint8

const (
	ActGrant     Action = 1
	ActEnroll    Action = 2
	ActEnrollOwn Action = 3
	ActRule      Action = 5
	ActRoute     Action = 6
	ActRouteOwn  Action = 7
	ActPool      Action = 8
	ActLast             = ActPool
)

func (a Action) Valid() bool {
	switch a {
	case ActGrant, ActEnroll, ActEnrollOwn, ActRule, ActRoute, ActRouteOwn, ActPool:
		return true
	}
	return false
}

type Cap struct {
	Action Action
	Area   Area
}

func (c *Cap) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	act, err := d.Uint()
	if err != nil {
		return err
	}
	if act > uint64(ActLast) || !Action(act).Valid() {
		return ErrValue
	}
	c.Action = Action(act)
	if err := c.Area.decode(d, lim, elemAreaItem, set); err != nil {
		return err
	}
	if (c.Area.Len() == 0) != (c.Action == ActRouteOwn) {
		return ErrValue
	}
	return nil
}

func (c Cap) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = codec.AppendUint(dst, uint64(c.Action))
	return c.Area.Append(dst)
}
