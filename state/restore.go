package state

import (
	"errors"
	"math"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

var ErrRecord = errors.New("state: invalid record")

type Loader struct {
	s       *State
	done    bool
	control bool
	sec     Section
}

type LoaderMark struct {
	sec                                                 Section
	control                                             bool
	keys, eras, facts, nodes, attached, allows, invites int
	pools, arena                                        int
}

func NewLoader() *Loader {
	return &Loader{s: empty()}
}

func (l *Loader) Mark() LoaderMark {
	s := l.s
	return LoaderMark{l.sec, l.control, len(s.keys), len(s.eras), len(s.facts), len(s.nodes), len(s.attached), len(s.allows), len(s.invites), len(s.pools), len(s.arena)}
}

func (l *Loader) Truncate(m LoaderMark) {
	if l.done {
		return
	}
	s := l.s
	l.sec, l.control = m.sec, m.control
	if !l.control {
		s.control = Control{}
	}
	s.keys, s.eras, s.facts = s.keys[:m.keys], s.eras[:m.eras], s.facts[:m.facts]
	s.nodes, s.attached, s.allows, s.invites = s.nodes[:m.nodes], s.attached[:m.attached], s.allows[:m.allows], s.invites[:m.invites]
	s.pools, s.arena = s.pools[:m.pools], s.arena[:m.arena]
}

func (l *Loader) Add(sec Section, d *codec.Decoder) error {
	if l.done {
		return ErrRecord
	}
	m := l.Mark()
	if err := l.add(sec, d); err != nil {
		l.Truncate(m)
		return err
	}
	return nil
}

func (l *Loader) add(sec Section, d *codec.Decoder) error {
	if sec < l.sec || sec >= Sections || (sec == SectionControl) == l.control {
		return ErrRecord
	}
	l.sec = sec
	switch sec {
	case SectionControl:
		if err := l.addControl(d); err != nil {
			return err
		}
		l.control = true
		return nil
	case SectionKeys:
		return l.addKey(d)
	case SectionEras:
		return l.addEra(d)
	}
	return l.addFact(d)
}

func (l *Loader) Finish() (*State, error) {
	s := l.s
	if l.done || !l.control {
		return nil, ErrRecord
	}
	l.done = true
	if !l.refsResolve() {
		return nil, ErrRecord
	}
	s.derive()
	if len(s.keyIndex) != len(s.keys) || !l.idsResolve() {
		return nil, ErrRecord
	}
	s.Commit()
	return s, nil
}

func (l *Loader) lim() *op.Limits {
	return &l.s.control.Params.Limits
}

func (l *Loader) kid(d *codec.Decoder) (KID, error) {
	v, err := d.Uint32()
	if err != nil {
		return NoKey, err
	}
	if v >= uint32(len(l.s.keys)) {
		return NoKey, ErrRecord
	}
	return KID(v), nil
}

func (l *Loader) optKID(d *codec.Decoder) (KID, error) {
	if d.Null() {
		return NoKey, nil
	}
	return l.kid(d)
}

func (l *Loader) rootOrKID(d *codec.Decoder) (KID, error) {
	v, err := d.Uint32()
	if err != nil {
		return NoKey, err
	}
	if KID(v) != NoKey && v >= uint32(len(l.s.keys)) {
		return NoKey, ErrRecord
	}
	return KID(v), nil
}

func (l *Loader) subject(d *codec.Decoder) (KID, error) {
	k, err := l.kid(d)
	if err != nil {
		return NoKey, err
	}
	if key := &l.s.keys[k]; key.Role != RoleSubject || key.Owner != uint32(k) {
		return NoKey, ErrRecord
	}
	return k, nil
}

func (l *Loader) issued(author KID, counter uint64) bool {
	last := l.s.control.RootCounter
	if author != NoKey {
		last = l.s.keys[author].Counter
	}
	return counter != 0 && counter <= last && counter <= math.MaxUint32
}

func optTime(d *codec.Decoder) (uint64, error) {
	if d.Null() {
		return 0, nil
	}
	v, err := d.Uint()
	if err == nil && v == 0 {
		err = ErrRecord
	}
	return v, err
}

func (l *Loader) addControl(d *codec.Decoder) error {
	c := &l.s.control
	if err := d.ArrayOf(8); err != nil {
		return err
	}
	chain, err := d.Bytes()
	if err != nil {
		return err
	}
	if len(chain) == 0 || len(chain) > op.MaxChainID {
		return ErrRecord
	}
	c.ChainID = append([]byte(nil), chain...)
	if c.AppVersion, err = d.Uint(); err != nil {
		return err
	}
	if c.Regenesis, err = d.Uint(); err != nil {
		return err
	}
	if c.Params, err = params.Decode(d); err != nil {
		return err
	}
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n == 0 || n > op.MaxSignatures {
		return ErrRecord
	}
	c.RootKeys = make([]KID, n)
	for i := range c.RootKeys {
		v, err := d.Uint32()
		if err != nil {
			return err
		}
		c.RootKeys[i] = KID(v)
	}
	t, err := d.Uint()
	if err != nil {
		return err
	}
	if t == 0 || t > uint64(n) {
		return ErrRecord
	}
	c.Threshold = uint8(t)
	if c.RootCounter, err = d.Uint(); err != nil {
		return err
	}
	if n, err = d.Array(); err != nil {
		return err
	}
	c.Anchors = make([]Anchor, n)
	for i := range c.Anchors {
		a := &c.Anchors[i]
		if err := d.ArrayOf(2); err != nil {
			return err
		}
		if err := d.FixedBytes(a.Validator[:]); err != nil {
			return err
		}
		v, err := d.Uint32()
		if err != nil {
			return err
		}
		a.Freshness = KID(v)
	}
	return nil
}

func (l *Loader) addKey(d *codec.Decoder) error {
	s := l.s
	id := uint32(len(s.keys))
	var k Key
	if err := d.ArrayOf(10); err != nil {
		return err
	}
	alg, err := d.Uint()
	if err != nil {
		return err
	}
	raw, err := d.Bytes()
	if err != nil {
		return err
	}
	role, err := d.Uint()
	if err != nil {
		return err
	}
	if role > uint64(RolePool) {
		return ErrRecord
	}
	k.Role = Role(role)
	if (k.Role == RoleWireGuard) != (alg == uint64(op.X25519)) {
		return ErrRecord
	}
	if k.Role == RoleWireGuard {
		if len(raw) != op.WireGuardKeySize {
			return ErrRecord
		}
	} else if _, err := op.NewPubKey(sig.Alg(alg), raw); err != nil || alg > math.MaxUint8 {
		return ErrRecord
	}
	k.Alg = sig.Alg(alg)
	copy(k.Bytes[:], raw)
	k.ID = op.PubKey{Alg: k.Alg, Bytes: raw}.ID()
	if k.Owner, err = d.Uint32(); err != nil {
		return err
	}
	switch k.Role {
	case RoleSubject:
		if k.Owner > id || k.Owner < id && (s.keys[k.Owner].Role != RoleSubject || s.keys[k.Owner].Owner != k.Owner) {
			return ErrRecord
		}
	case RoleRoot, RoleFreshness:
		if k.Owner != 0 {
			return ErrRecord
		}
	}
	if k.Counter, err = d.Uint(); err != nil {
		return err
	}
	if k.Day, err = d.Uint32(); err != nil {
		return err
	}
	if k.DayCount, err = d.Uint32(); err != nil {
		return err
	}
	if k.Dead, err = d.Bool(); err != nil {
		return err
	}
	first := k.Role == RoleSubject && k.Owner == id
	if !d.Null() {
		label, err := d.Label()
		if err != nil {
			return err
		}
		if !first {
			return ErrRecord
		}
		k.Label = s.store(label)
	}
	if k.RevokedAt, err = optTime(d); err != nil {
		return err
	}
	if k.RevokedAt != 0 && !first {
		return ErrRecord
	}
	s.keys = append(s.keys, k)
	return nil
}

func (l *Loader) addEra(d *codec.Decoder) error {
	s := l.s
	var e Era
	if err := d.ArrayOf(12); err != nil {
		return err
	}
	var err error
	if e.RefAuthor, err = l.optKID(d); err != nil {
		return err
	}
	if e.RefCounter, err = d.Uint(); err != nil {
		return err
	}
	if !l.issued(e.RefAuthor, e.RefCounter) {
		return ErrRecord
	}
	if e.Subject, err = l.subject(d); err != nil {
		return err
	}
	if d.Null() {
		e.Issuer = NoEra
	} else {
		v, err := d.Uint32()
		if err != nil {
			return err
		}
		e.Issuer = EID(v)
	}
	if e.Author, err = l.optKID(d); err != nil {
		return err
	}
	caps, err := op.DecodeCaps(d, l.lim())
	if err != nil {
		return err
	}
	e.Caps = s.store(caps.Bytes())
	if e.NodeLimit, err = d.Uint32(); err != nil {
		return err
	}
	if e.DeviceLimit, err = d.Uint32(); err != nil {
		return err
	}
	if e.FactLimit, err = d.Uint32(); err != nil {
		return err
	}
	if e.Term, err = d.Uint(); err != nil {
		return err
	}
	if e.ClosedAt, err = optTime(d); err != nil {
		return err
	}
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n > s.control.Params.MaxGuards {
		return ErrRecord
	}
	e.NGuards = uint8(n)
	for i := range n {
		if e.Guards[i], err = l.kid(d); err != nil {
			return err
		}
	}
	s.eras = append(s.eras, e)
	return nil
}

func (l *Loader) addFact(d *codec.Decoder) error {
	s := l.s
	id := uint32(len(s.facts))
	var f Fact
	if err := d.ArrayOf(9); err != nil {
		return err
	}
	kind, err := d.Uint()
	if err != nil {
		return err
	}
	if kind > uint64(FactPool) {
		return ErrRecord
	}
	f.Kind = FactKind(kind)
	if f.RefAuthor, err = l.rootOrKID(d); err != nil {
		return err
	}
	if f.RefCounter, err = d.Uint(); err != nil {
		return err
	}
	if !l.issued(f.RefAuthor, f.RefCounter) {
		return ErrRecord
	}
	if f.RefIndex, err = d.Uint32(); err != nil {
		return err
	}
	b, err := d.Uint32()
	if err != nil {
		return err
	}
	if b >= uint32(len(s.eras)) {
		return ErrRecord
	}
	f.Basis = EID(b)
	if f.Author, err = l.rootOrKID(d); err != nil {
		return err
	}
	if f.GoneAt, err = optTime(d); err != nil {
		return err
	}
	if f.ViaInvite, err = d.Bool(); err != nil {
		return err
	}
	switch f.Kind {
	case FactNode:
		err = l.addNode(d, &f, id)
	case FactTag, FactRoute:
		err = l.addAttached(d, &f, id)
	case FactAllow:
		err = l.addAllow(d, &f)
	case FactInvite:
		err = l.addInvite(d, &f, id)
	default:
		err = l.addPool(d, &f, id)
	}
	if err != nil {
		return err
	}
	s.facts = append(s.facts, f)
	return nil
}

func (l *Loader) ownedKey(d *codec.Decoder, role Role, owner uint32) (KID, error) {
	k, err := l.kid(d)
	if err != nil {
		return NoKey, err
	}
	if key := &l.s.keys[k]; key.Role != role || key.Owner != owner {
		return NoKey, ErrRecord
	}
	return k, nil
}

func (l *Loader) addNode(d *codec.Decoder, f *Fact, id uint32) error {
	s := l.s
	var n Node
	if err := d.ArrayOf(6); err != nil {
		return err
	}
	var err error
	if n.Key, err = l.ownedKey(d, RoleNode, id); err != nil {
		return err
	}
	if n.WireGuard, err = l.ownedKey(d, RoleWireGuard, id); err != nil {
		return err
	}
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	owner, err := d.Uint()
	if err != nil {
		return err
	}
	switch owner {
	case 0:
		n.Personal = true
		if n.Subject, err = l.subject(d); err != nil {
			return err
		}
	case 1:
		area, err := op.DecodePath(d, l.lim())
		if err != nil {
			return err
		}
		n.Area = s.store(area.Bytes())
	default:
		return ErrRecord
	}
	name, err := d.Label()
	if err != nil {
		return err
	}
	n.Name = s.store(name)
	if !d.Null() {
		if err := d.FixedBytes(n.IPv4[:]); err != nil {
			return err
		}
		n.HasIPv4 = true
	}
	if n.LifetimeEnd, err = optTime(d); err != nil {
		return err
	}
	f.Ext = uint32(len(s.nodes))
	s.nodes = append(s.nodes, n)
	return nil
}

func (l *Loader) addAttached(d *codec.Decoder, f *Fact, id uint32) error {
	s := l.s
	var a Attached
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	node, err := d.Uint32()
	if err != nil {
		return err
	}
	if node >= id || s.facts[node].Kind != FactNode && (f.Kind != FactTag || s.facts[node].Kind != FactPool) {
		return ErrRecord
	}
	a.Node = FID(node)
	if f.Kind == FactTag {
		p, err := op.DecodePath(d, l.lim())
		if err != nil {
			return err
		}
		a.Path = s.store(p.Bytes())
	} else {
		p, err := op.DecodePrefixes(d, l.lim())
		if err != nil {
			return err
		}
		if p.Len() == 0 {
			return ErrRecord
		}
		a.Prefixes = s.store(p.Bytes())
	}
	f.Ext = uint32(len(s.attached))
	s.attached = append(s.attached, a)
	return nil
}

func (l *Loader) tagEnd(d *codec.Decoder, t *TagEnd) error {
	if err := d.ArrayOf(2); err != nil {
		return err
	}
	kind, err := d.Uint()
	if err != nil {
		return err
	}
	switch kind {
	case 0:
		p, err := op.DecodePath(d, l.lim())
		if err != nil {
			return err
		}
		t.Path = l.s.store(p.Bytes())
	case 1:
		t.User = true
		if t.Subject, err = l.subject(d); err != nil {
			return err
		}
	default:
		return ErrRecord
	}
	return nil
}

func (l *Loader) addAllow(d *codec.Decoder, f *Fact) error {
	s := l.s
	var a Allow
	if err := d.ArrayOf(4); err != nil {
		return err
	}
	if err := l.tagEnd(d, &a.Source); err != nil {
		return err
	}
	if err := l.tagEnd(d, &a.Destination); err != nil {
		return err
	}
	ports, err := op.DecodePortRanges(d, l.lim())
	if err != nil {
		return err
	}
	if ports.Len() == 0 {
		return ErrRecord
	}
	a.Ports = s.store(ports.Bytes())
	prefixes, err := op.DecodePrefixes(d, l.lim())
	if err != nil {
		return err
	}
	a.Prefixes = s.store(prefixes.Bytes())
	f.Ext = uint32(len(s.allows))
	s.allows = append(s.allows, a)
	return nil
}

func (l *Loader) addInvite(d *codec.Decoder, f *Fact, id uint32) error {
	s := l.s
	var v Invite
	if err := d.ArrayOf(6); err != nil {
		return err
	}
	var err error
	if v.Key, err = l.ownedKey(d, RoleInvite, id); err != nil {
		return err
	}
	tags, err := op.DecodePaths(d, l.lim())
	if err != nil {
		return err
	}
	v.Tags = s.store(tags.Bytes())
	owner, err := op.DecodePath(d, l.lim())
	if err != nil {
		return err
	}
	v.Owner = s.store(owner.Bytes())
	if v.Remaining, err = d.Uint32(); err != nil {
		return err
	}
	if v.Expiry, err = d.Uint(); err != nil {
		return err
	}
	if v.NodeLifetime, err = optTime(d); err != nil {
		return err
	}
	f.Ext = uint32(len(s.invites))
	s.invites = append(s.invites, v)
	return nil
}

func (l *Loader) addPool(d *codec.Decoder, f *Fact, id uint32) error {
	s := l.s
	var p Pool
	if err := d.ArrayOf(3); err != nil {
		return err
	}
	var err error
	if p.Key, err = l.ownedKey(d, RolePool, id); err != nil {
		return err
	}
	area, err := op.DecodePath(d, l.lim())
	if err != nil {
		return err
	}
	p.Area = s.store(area.Bytes())
	if p.MemberLimit, err = d.Uint32(); err != nil {
		return err
	}
	if p.MemberLimit == 0 || f.ViaInvite {
		return ErrRecord
	}
	f.Ext = uint32(len(s.pools))
	s.pools = append(s.pools, p)
	return nil
}

func (l *Loader) refsResolve() bool {
	s := l.s
	c := &s.control
	for _, k := range c.RootKeys {
		if uint32(k) >= uint32(len(s.keys)) || s.keys[k].Role != RoleRoot {
			return false
		}
	}
	for _, a := range c.Anchors {
		if uint32(a.Freshness) >= uint32(len(s.keys)) || s.keys[a.Freshness].Role != RoleFreshness {
			return false
		}
	}
	for i := range s.eras {
		if x := s.eras[i].Issuer; x != NoEra && (uint32(x) >= uint32(len(s.eras)) || int(x) == i || s.eras[x].Issuer != NoEra) {
			return false
		}
	}
	for k := range s.keys {
		key := &s.keys[k]
		switch key.Role {
		case RoleNode, RoleWireGuard, RoleInvite, RolePool:
			if key.Owner >= uint32(len(s.facts)) || !l.owns(FID(key.Owner), KID(k)) {
				return false
			}
		}
	}
	return true
}

func (l *Loader) owns(f FID, k KID) bool {
	s := l.s
	fact := &s.facts[f]
	switch fact.Kind {
	case FactNode:
		n := &s.nodes[fact.Ext]
		return n.Key == k || n.WireGuard == k
	case FactInvite:
		return s.invites[fact.Ext].Key == k
	case FactPool:
		return s.pools[fact.Ext].Key == k
	}
	return false
}

func (l *Loader) idsResolve() bool {
	s := l.s
	for e := range s.eras {
		ref := op.EraRef{Counter: s.eras[e].RefCounter}
		if a := s.eras[e].RefAuthor; a != NoKey {
			ref.Author = s.keys[a].ID
		}
		if got, ok := s.EraByRef(ref); !ok || got != EID(e) {
			return false
		}
	}
	for f := range s.facts {
		if s.facts[f].RefAuthor != NoKey && uint32(s.facts[f].RefAuthor) >= uint32(len(s.keys)) {
			return false
		}
		if got, ok := s.FactByRef(s.ref(FID(f))); !ok || got != FID(f) {
			return false
		}
	}
	return true
}
