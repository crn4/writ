package state

import (
	"crypto/sha256"
	"encoding/binary"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/merkle"
)

type Section uint8

const (
	SectionControl Section = iota
	SectionKeys
	SectionEras
	SectionFacts
	Sections
)

const appHashDomain = "writ/apphash/v1"

var controlLeaf = [1]uint32{0}

func appendOptKID(dst []byte, k KID) []byte {
	if k == NoKey {
		return codec.AppendNull(dst)
	}
	return codec.AppendUint(dst, uint64(k))
}

func appendOptEID(dst []byte, e EID) []byte {
	if e == NoEra {
		return codec.AppendNull(dst)
	}
	return codec.AppendUint(dst, uint64(e))
}

func appendOptTime(dst []byte, t uint64) []byte {
	if t == 0 {
		return codec.AppendNull(dst)
	}
	return codec.AppendUint(dst, t)
}

func (s *State) appendControl(dst []byte) []byte {
	c := &s.control
	dst = codec.AppendArray(dst, 8)
	dst = codec.AppendBytes(dst, c.ChainID)
	dst = codec.AppendUint(dst, c.AppVersion)
	dst = codec.AppendUint(dst, c.Regenesis)
	dst = c.Params.Append(dst)
	dst = codec.AppendArray(dst, uint64(len(c.RootKeys)))
	for _, k := range c.RootKeys {
		dst = codec.AppendUint(dst, uint64(k))
	}
	dst = codec.AppendUint(dst, uint64(c.Threshold))
	dst = codec.AppendUint(dst, c.RootCounter)
	dst = codec.AppendArray(dst, uint64(len(c.Anchors)))
	for _, a := range c.Anchors {
		dst = codec.AppendArray(dst, 2)
		dst = codec.AppendBytes(dst, a.Validator[:])
		dst = codec.AppendUint(dst, uint64(a.Freshness))
	}
	return dst
}

func (s *State) appendKey(dst []byte, k *Key) []byte {
	dst = codec.AppendArray(dst, 10)
	dst = codec.AppendUint(dst, uint64(k.Alg))
	dst = codec.AppendBytes(dst, k.Raw())
	dst = codec.AppendUint(dst, uint64(k.Role))
	dst = codec.AppendUint(dst, uint64(k.Owner))
	dst = codec.AppendUint(dst, k.Counter)
	dst = codec.AppendUint(dst, uint64(k.Day))
	dst = codec.AppendUint(dst, uint64(k.DayCount))
	dst = codec.AppendBool(dst, k.Dead)
	if k.Label.n == 0 {
		dst = codec.AppendNull(dst)
	} else {
		dst = codec.AppendLabel(dst, s.Bytes(k.Label))
	}
	return appendOptTime(dst, k.RevokedAt)
}

func (s *State) appendEra(dst []byte, e *Era) []byte {
	dst = codec.AppendArray(dst, 12)
	dst = appendOptKID(dst, e.RefAuthor)
	dst = codec.AppendUint(dst, e.RefCounter)
	dst = codec.AppendUint(dst, uint64(e.Subject))
	dst = appendOptEID(dst, e.Issuer)
	dst = appendOptKID(dst, e.Author)
	dst = append(dst, s.Bytes(e.Caps)...)
	dst = codec.AppendUint(dst, uint64(e.NodeLimit))
	dst = codec.AppendUint(dst, uint64(e.DeviceLimit))
	dst = codec.AppendUint(dst, uint64(e.FactLimit))
	dst = codec.AppendUint(dst, e.Term)
	dst = appendOptTime(dst, e.ClosedAt)
	dst = codec.AppendArray(dst, uint64(e.NGuards))
	for _, g := range e.Guards[:e.NGuards] {
		dst = codec.AppendUint(dst, uint64(g))
	}
	return dst
}

func (s *State) appendTagEnd(dst []byte, t *TagEnd) []byte {
	dst = codec.AppendArray(dst, 2)
	if t.User {
		return codec.AppendUint(codec.AppendUint(dst, 1), uint64(t.Subject))
	}
	return append(codec.AppendUint(dst, 0), s.Bytes(t.Path)...)
}

func (s *State) appendFact(dst []byte, id FID) []byte {
	f := &s.facts[id]
	dst = codec.AppendArray(dst, 9)
	dst = codec.AppendUint(dst, uint64(f.Kind))
	dst = codec.AppendUint(dst, uint64(f.RefAuthor))
	dst = codec.AppendUint(dst, f.RefCounter)
	dst = codec.AppendUint(dst, uint64(f.RefIndex))
	dst = codec.AppendUint(dst, uint64(f.Basis))
	dst = codec.AppendUint(dst, uint64(f.Author))
	dst = appendOptTime(dst, f.GoneAt)
	dst = codec.AppendBool(dst, f.ViaInvite)
	switch f.Kind {
	case FactNode:
		n := &s.nodes[f.Ext]
		dst = codec.AppendArray(dst, 6)
		dst = codec.AppendUint(dst, uint64(n.Key))
		dst = codec.AppendUint(dst, uint64(n.WireGuard))
		dst = codec.AppendArray(dst, 2)
		if n.Personal {
			dst = codec.AppendUint(codec.AppendUint(dst, 0), uint64(n.Subject))
		} else {
			dst = append(codec.AppendUint(dst, 1), s.Bytes(n.Area)...)
		}
		dst = codec.AppendLabel(dst, s.Bytes(n.Name))
		if n.HasIPv4 {
			dst = codec.AppendBytes(dst, n.IPv4[:])
		} else {
			dst = codec.AppendNull(dst)
		}
		return appendOptTime(dst, n.LifetimeEnd)
	case FactTag:
		a := &s.attached[f.Ext]
		dst = codec.AppendUint(codec.AppendArray(dst, 2), uint64(a.Node))
		return append(dst, s.Bytes(a.Path)...)
	case FactRoute:
		a := &s.attached[f.Ext]
		dst = codec.AppendUint(codec.AppendArray(dst, 2), uint64(a.Node))
		return append(dst, s.Bytes(a.Prefixes)...)
	case FactPool:
		p := &s.pools[f.Ext]
		dst = codec.AppendUint(codec.AppendArray(dst, 3), uint64(p.Key))
		dst = append(dst, s.Bytes(p.Area)...)
		return codec.AppendUint(dst, uint64(p.MemberLimit))
	case FactAllow:
		a := &s.allows[f.Ext]
		dst = codec.AppendArray(dst, 4)
		dst = s.appendTagEnd(dst, &a.Source)
		dst = s.appendTagEnd(dst, &a.Destination)
		dst = append(dst, s.Bytes(a.Ports)...)
		return append(dst, s.Bytes(a.Prefixes)...)
	}
	v := &s.invites[f.Ext]
	dst = codec.AppendArray(dst, 6)
	dst = codec.AppendUint(dst, uint64(v.Key))
	dst = append(dst, s.Bytes(v.Tags)...)
	dst = append(dst, s.Bytes(v.Owner)...)
	dst = codec.AppendUint(dst, uint64(v.Remaining))
	dst = codec.AppendUint(dst, v.Expiry)
	return appendOptTime(dst, v.NodeLifetime)
}

func (s *State) AppendRecord(dst []byte, sec Section, id uint32) []byte {
	switch sec {
	case SectionControl:
		return s.appendControl(dst)
	case SectionKeys:
		return s.appendKey(dst, &s.keys[id])
	case SectionEras:
		return s.appendEra(dst, &s.eras[id])
	}
	return s.appendFact(dst, FID(id))
}

func AppendLeafPrefix(dst []byte, sec Section, id uint32) []byte {
	return binary.BigEndian.AppendUint32(append(dst, 0x00, byte(sec)), id)
}

func (s *State) leaf(sec Section, id uint32) merkle.Hash {
	s.enc = s.AppendRecord(AppendLeafPrefix(s.enc[:0], sec, id), sec, id)
	return sha256.Sum256(s.enc)
}

func (s *State) SectionLen(sec Section) int {
	switch sec {
	case SectionControl:
		return 1
	case SectionKeys:
		return len(s.keys)
	case SectionEras:
		return len(s.eras)
	}
	return len(s.facts)
}

func (s *State) refresh(sec Section, dirty []uint32) {
	t := &s.trees[sec]
	n := uint32(s.SectionLen(sec))
	for _, id := range dirty {
		if id < uint32(t.Len()) && id < n {
			t.Set(id, s.leaf(sec, id))
		}
	}
	for id := uint32(t.Len()); id < n; id++ {
		t.Append(s.leaf(sec, id))
	}
}

func (s *State) Commit() [sha256.Size]byte {
	if s.dirty.control || s.trees[SectionControl].Len() == 0 {
		s.refresh(SectionControl, controlLeaf[:])
	}
	s.refresh(SectionKeys, s.dirty.keys)
	s.refresh(SectionEras, s.dirty.eras)
	s.refresh(SectionFacts, s.dirty.facts)
	s.dirty.keys, s.dirty.eras, s.dirty.facts, s.dirty.control = s.dirty.keys[:0], s.dirty.eras[:0], s.dirty.facts[:0], false
	s.Release()
	return s.AppHash()
}

func (s *State) AppHash() [sha256.Size]byte {
	var counts [Sections]uint32
	var roots [Sections]merkle.Hash
	for sec := range Sections {
		counts[sec], roots[sec] = uint32(s.trees[sec].Len()), s.trees[sec].Root()
	}
	return AppHashOf(&counts, &roots)
}

func AppHashOf(counts *[Sections]uint32, roots *[Sections]merkle.Hash) [sha256.Size]byte {
	var buf [1 + len(appHashDomain) + int(Sections)*sha256.Size]byte
	buf[0] = 0x03
	n := 1 + copy(buf[1:], appHashDomain)
	for sec := range Sections {
		r := sectionRoot(sec, counts[sec], &roots[sec])
		n += copy(buf[n:], r[:])
	}
	return sha256.Sum256(buf[:])
}

func sectionRoot(sec Section, count uint32, root *merkle.Hash) merkle.Hash {
	var buf [2 + 4 + sha256.Size]byte
	buf[0], buf[1] = 0x02, byte(sec)
	binary.BigEndian.PutUint32(buf[2:], count)
	copy(buf[6:], root[:])
	return sha256.Sum256(buf[:])
}
