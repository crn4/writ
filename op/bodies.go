package op

import (
	"github.com/crn4/writ/codec"
)

func decodeUint32(d *codec.Decoder, v *uint32) error {
	var err error
	*v, err = d.Uint32()
	return err
}

func decodeUint64(d *codec.Decoder, v *uint64) error {
	var err error
	*v, err = d.Uint()
	return err
}

func (g *Grant) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(7); err != nil {
		return err
	}
	if err := g.Subject.decode(d, lim); err != nil {
		return err
	}
	if !d.Null() {
		var err error
		if g.Label, err = d.Label(); err != nil {
			return err
		}
	}
	if err := g.Caps.decode(d, lim, elemCap, set); err != nil {
		return err
	}
	if err := oneCapPerAction(g.Caps); err != nil {
		return err
	}
	if err := decodeUint32(d, &g.NodeLimit); err != nil {
		return err
	}
	if err := decodeUint32(d, &g.DeviceLimit); err != nil {
		return err
	}
	if err := decodeUint32(d, &g.FactLimit); err != nil {
		return err
	}
	return decodeUint64(d, &g.Term)
}

func oneCapPerAction(caps Caps) error {
	var prev Action
	for c := caps.Cursor(); c.Next(); {
		act := c.Cap().Action
		if act == prev {
			return ErrUnordered
		}
		prev = act
	}
	return nil
}

func (g Grant) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 7)
	dst = g.Subject.Append(dst)
	if g.Label == nil {
		dst = codec.AppendNull(dst)
	} else {
		dst = codec.AppendLabel(dst, g.Label)
	}
	dst = g.Caps.Append(dst)
	dst = codec.AppendUint(dst, uint64(g.NodeLimit))
	dst = codec.AppendUint(dst, uint64(g.DeviceLimit))
	dst = codec.AppendUint(dst, uint64(g.FactLimit))
	return codec.AppendUint(dst, g.Term)
}

func (e *Extend) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	if err := e.Era.decode(d, lim); err != nil {
		return err
	}
	return decodeUint64(d, &e.Term)
}

func (e Extend) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = e.Era.Append(dst)
	return codec.AppendUint(dst, e.Term)
}

func (r *RevokeEra) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(1); err != nil {
		return err
	}
	return r.Era.decode(d, lim)
}

func (r RevokeEra) Append(dst []byte) []byte {
	return r.Era.Append(codec.AppendArray(dst, 1))
}

func (r *RevokeSubject) decode(d *codec.Decoder, _ *Limits) error {
	if err := d.ArrayOf(1); err != nil {
		return err
	}
	return decodeKeyID(d, &r.Subject)
}

func (r RevokeSubject) Append(dst []byte) []byte {
	return r.Subject.Append(codec.AppendArray(dst, 1))
}

func (r *Replace) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	if err := r.Node.decode(d, lim); err != nil {
		return err
	}
	var err error
	r.Transfer, err = d.Bool()
	return err
}

func (r Replace) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = r.Node.Append(dst)
	return codec.AppendBool(dst, r.Transfer)
}

func (e *Enroll) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(7); err != nil {
		return err
	}
	if err := e.Node.decode(d, lim); err != nil {
		return err
	}
	if err := d.FixedBytes(e.WireGuard[:]); err != nil {
		return err
	}
	if err := e.Owner.decode(d, lim); err != nil {
		return err
	}
	var err error
	if e.Name, err = d.Label(); err != nil {
		return err
	}
	e.HasIPv4 = !d.Null()
	if e.HasIPv4 {
		if err := d.FixedBytes(e.IPv4[:]); err != nil {
			return err
		}
	}
	if err := e.Tags.decode(d, lim, elemPath, set); err != nil {
		return err
	}
	e.HasReplace = !d.Null()
	if !e.HasReplace {
		return nil
	}
	return e.Replace.decode(d, lim)
}

func (e Enroll) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 7)
	dst = e.Node.Append(dst)
	dst = codec.AppendBytes(dst, e.WireGuard[:])
	dst = e.Owner.Append(dst)
	dst = codec.AppendLabel(dst, e.Name)
	if e.HasIPv4 {
		dst = codec.AppendBytes(dst, e.IPv4[:])
	} else {
		dst = codec.AppendNull(dst)
	}
	dst = e.Tags.Append(dst)
	if !e.HasReplace {
		return codec.AppendNull(dst)
	}
	return e.Replace.Append(dst)
}

func (v *Pool) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(4); err != nil {
		return err
	}
	if err := v.Key.decode(d, lim); err != nil {
		return err
	}
	if err := v.Tags.decode(d, lim, elemPath, set); err != nil {
		return err
	}
	if err := v.Owner.decode(d, lim); err != nil {
		return err
	}
	if err := decodeUint32(d, &v.MemberLimit); err != nil {
		return err
	}
	if v.MemberLimit == 0 {
		return ErrValue
	}
	return nil
}

func (v Pool) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 4)
	dst = v.Key.Append(dst)
	dst = v.Tags.Append(dst)
	dst = v.Owner.Append(dst)
	return codec.AppendUint(dst, uint64(v.MemberLimit))
}

func (f *Fact) decode(d *codec.Decoder, lim *Limits) error {
	n, err := d.Array()
	if err != nil {
		return err
	}
	kind, err := d.Uint()
	if err != nil {
		return err
	}
	if kind > uint64(FactRoute) {
		return ErrValue
	}
	f.Kind = FactKind(kind)
	switch {
	case f.Kind == FactTag && n == 3:
		if err := f.Node.decode(d, lim); err != nil {
			return err
		}
		return f.Tag.decode(d, lim)
	case f.Kind == FactAllow && n == 5:
		if err := f.Source.decode(d, lim); err != nil {
			return err
		}
		if err := f.Destination.decode(d, lim); err != nil {
			return err
		}
		if err := f.Ports.decode(d, lim, elemPortRange, setNonEmpty); err != nil {
			return err
		}
		return f.Prefixes.decode(d, lim, elemPrefix, set)
	case f.Kind == FactRoute && (n == 3 || n == 4):
		if err := f.Node.decode(d, lim); err != nil {
			return err
		}
		if err := f.Prefixes.decode(d, lim, elemPrefix, setNonEmpty); err != nil {
			return err
		}
		if n == 3 {
			return nil
		}
		var err error
		f.DNS, err = DecodeAddresses(d, lim)
		return err
	}
	return ErrValue
}

func (f Fact) Append(dst []byte) []byte {
	switch f.Kind {
	case FactTag:
		dst = codec.AppendUint(codec.AppendArray(dst, 3), uint64(FactTag))
		return f.Tag.Append(f.Node.Append(dst))
	case FactAllow:
		dst = codec.AppendUint(codec.AppendArray(dst, 5), uint64(FactAllow))
		dst = f.Destination.Append(f.Source.Append(dst))
		return f.Prefixes.Append(f.Ports.Append(dst))
	}
	if f.DNS.Len() == 0 {
		dst = codec.AppendUint(codec.AppendArray(dst, 3), uint64(FactRoute))
		return f.Prefixes.Append(f.Node.Append(dst))
	}
	dst = codec.AppendUint(codec.AppendArray(dst, 4), uint64(FactRoute))
	return f.DNS.Append(f.Prefixes.Append(f.Node.Append(dst)))
}

func (a *Assert) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(1); err != nil {
		return err
	}
	return a.Fact.decode(d, lim)
}

func (a Assert) Append(dst []byte) []byte {
	return a.Fact.Append(codec.AppendArray(dst, 1))
}

func (r *Retract) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(1); err != nil {
		return err
	}
	return r.Facts.decode(d, lim, elemFactRef, setNonEmpty)
}

func (r Retract) Append(dst []byte) []byte {
	return r.Facts.Append(codec.AppendArray(dst, 1))
}

func (r *Retire) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(1); err != nil {
		return err
	}
	return r.Node.decode(d, lim)
}

func (r Retire) Append(dst []byte) []byte {
	return r.Node.Append(codec.AppendArray(dst, 1))
}

func (a *Adopt) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	if err := a.Eras.decode(d, lim, elemEraRef, set); err != nil {
		return err
	}
	if err := a.Facts.decode(d, lim, elemFactRef, set); err != nil {
		return err
	}
	if a.Eras.Len()+a.Facts.Len() == 0 {
		return ErrEmpty
	}
	return nil
}

func (a Adopt) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	return a.Facts.Append(a.Eras.Append(dst))
}

func (v *ValidatorKey) decode(d *codec.Decoder, _ *Limits) error {
	return d.FixedBytes(v[:])
}

func (v ValidatorKey) Append(dst []byte) []byte {
	return codec.AppendBytes(dst, v[:])
}

func (a *Anchor) decode(d *codec.Decoder, lim *Limits) error {
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n != 2 && n != 3 {
		return ErrValue
	}
	if err := a.Validator.decode(d, lim); err != nil {
		return err
	}
	if err := a.Freshness.decode(d, lim); err != nil {
		return err
	}
	a.HasEndpoint = n == 3
	if !a.HasEndpoint {
		a.Endpoint = Endpoint{}
		return nil
	}
	return a.Endpoint.Decode(d)
}

func (a Anchor) Append(dst []byte) []byte {
	if !a.HasEndpoint {
		dst = codec.AppendArray(dst, 2)
		return a.Freshness.Append(a.Validator.Append(dst))
	}
	dst = codec.AppendArray(dst, 3)
	return a.Endpoint.Append(a.Freshness.Append(a.Validator.Append(dst)))
}

func (e *Endpoint) Decode(d *codec.Decoder) error {
	if err := d.ArrayOf(4); err != nil {
		return err
	}
	if err := e.Addr.decode(d, nil); err != nil {
		return err
	}
	p, err := d.Uint()
	if err != nil {
		return err
	}
	if p == 0 || p > 65535 {
		return ErrValue
	}
	q, err := d.Uint()
	if err != nil {
		return err
	}
	if q == 0 || q > 65535 || q == p {
		return ErrValue
	}
	e.Port, e.P2PPort = uint16(p), uint16(q)
	if err := d.FixedBytes(e.NodeID[:]); err != nil {
		return err
	}
	if e.NodeID == [20]byte{} {
		return ErrValue
	}
	return nil
}

func (e Endpoint) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 4)
	dst = e.Addr.Append(dst)
	dst = codec.AppendUint(dst, uint64(e.Port))
	dst = codec.AppendUint(dst, uint64(e.P2PPort))
	return codec.AppendBytes(dst, e.NodeID[:])
}

func (a *AnchorSet) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	if err := a.Remove.decode(d, lim, elemValidator, set); err != nil {
		return err
	}
	if err := a.Add.decode(d, lim, elemAnchor, set); err != nil {
		return err
	}
	if a.Remove.Len()+a.Add.Len() == 0 {
		return ErrEmpty
	}
	return nil
}

func (a AnchorSet) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	return a.Add.Append(a.Remove.Append(dst))
}

func (r *RootKeys) decode(d *codec.Decoder, lim *Limits) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	if err := r.Keys.decode(d, lim, elemPubKey, orderedNonEmpty); err != nil {
		return err
	}
	t, err := d.Uint()
	if err != nil {
		return err
	}
	if r.Keys.Len() > MaxSignatures || t == 0 || t > uint64(r.Keys.Len()) {
		return ErrValue
	}
	r.Threshold = uint8(t)
	return nil
}

func (r RootKeys) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = r.Keys.Append(dst)
	return codec.AppendUint(dst, uint64(r.Threshold))
}

func (u *Upgrade) decode(d *codec.Decoder) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	var err error
	if u.Version, err = d.Uint(); err != nil {
		return err
	}
	if u.At, err = d.Uint(); err != nil {
		return err
	}
	if u.Version == 0 || u.At == 0 {
		return ErrValue
	}
	return nil
}

func (u Upgrade) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = codec.AppendUint(dst, u.Version)
	return codec.AppendUint(dst, u.At)
}
