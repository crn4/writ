package rtnl

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
)

const (
	msgNewRoute = 24
	msgDelRoute = 25
	msgGetRoute = 26
	msgNewAddr  = 20
	msgGetAddr  = 22
	msgNewRule  = 32
	msgDelRule  = 33
	msgGetRule  = 34

	msgError = 2
	msgDone  = 3

	flagRequest = 0x1
	flagMulti   = 0x2
	flagAck     = 0x4
	flagDump    = 0x300
	flagReplace = 0x100
	flagExcl    = 0x200
	flagIntr    = 0x10
	flagCreate  = 0x400

	headerLen = 16
	bodyLen   = 12

	familyInet  = 2
	familyInet6 = 10

	routeUnicast     = 1
	routeUnreachable = 7
	scopeUniverse    = 0
	scopeLink        = 253
	scopeNowhere     = 255
	protoStatic      = 4

	attrDst      = 1
	attrOif      = 4
	attrPriority = 6
	attrPrefSrc  = 7
	attrTable    = 15

	ruleAttrDst      = 1
	ruleAttrSrc      = 2
	ruleAttrIifName  = 3
	ruleAttrPriority = 6
	ruleAttrTable    = 15
	ruleAttrUIDRange = 20
	ruleAttrProtocol = 21
	ruleToTable      = 1
	ruleInvert       = 0x2
)

var (
	ErrReply       = errors.New("rtnl: malformed netlink message")
	ErrInterrupted = errors.New("rtnl: the dump changed while it was read")
)

type Route struct {
	Dst         netip.Prefix
	Table       uint32
	Metric      uint32
	Unreachable bool
	Oif         uint32
	Src         netip.Addr
}

type Rule struct {
	V6       bool
	Src      netip.Prefix
	Dst      netip.Prefix
	Iif      string
	Priority uint32
	Table    uint32
	UIDs     bool
	UIDStart uint32
	UIDEnd   uint32
	Invert   bool
	Proto    uint8
}

func family(v6 bool) uint8 {
	if v6 {
		return familyInet6
	}
	return familyInet
}

type builder struct {
	b []byte
}

func (w *builder) message(typ, flags uint16, seq uint32, body func()) {
	start := len(w.b)
	w.b = binary.NativeEndian.AppendUint32(w.b, 0)
	w.b = binary.NativeEndian.AppendUint16(w.b, typ)
	w.b = binary.NativeEndian.AppendUint16(w.b, flagRequest|flags)
	w.b = binary.NativeEndian.AppendUint32(w.b, seq)
	w.b = binary.NativeEndian.AppendUint32(w.b, 0)
	body()
	binary.NativeEndian.PutUint32(w.b[start:], uint32(len(w.b)-start))
}

func (w *builder) attr(typ uint16, data []byte) {
	w.b = binary.NativeEndian.AppendUint16(w.b, uint16(4+len(data)))
	w.b = binary.NativeEndian.AppendUint16(w.b, typ)
	w.b = append(w.b, data...)
	for len(w.b)%4 != 0 {
		w.b = append(w.b, 0)
	}
}

func (w *builder) u32(typ uint16, v uint32) {
	w.attr(typ, binary.NativeEndian.AppendUint32(nil, v))
}

func AddRoute(b []byte, seq uint32, r *Route) []byte {
	return route(b, msgNewRoute, flagAck|flagCreate|flagReplace, seq, r)
}

func DelRoute(b []byte, seq uint32, r *Route) []byte {
	return route(b, msgDelRoute, flagAck, seq, r)
}

func route(b []byte, typ, flags uint16, seq uint32, r *Route) []byte {
	w := builder{b}
	w.message(typ, flags, seq, func() {
		proto, kind, scope := byte(protoStatic), byte(routeUnicast), byte(scopeLink)
		switch {
		case typ == msgDelRoute:
			proto, kind, scope = 0, 0, scopeNowhere
		case r.Unreachable:
			kind, scope = routeUnreachable, scopeUniverse
		}
		w.b = append(w.b, family(r.Dst.Addr().Is6()), byte(r.Dst.Bits()), 0, 0, 0, proto, scope, kind, 0, 0, 0, 0)
		w.attr(attrDst, r.Dst.Addr().AsSlice())
		w.u32(attrTable, r.Table)
		w.u32(attrPriority, r.Metric)
		if !r.Unreachable && typ == msgNewRoute {
			w.u32(attrOif, r.Oif)
			if r.Src.IsValid() {
				w.attr(attrPrefSrc, r.Src.AsSlice())
			}
		}
	})
	return w.b
}

func AddRule(b []byte, seq uint32, r *Rule) []byte {
	return rule(b, msgNewRule, flagAck|flagCreate|flagExcl, seq, r)
}

func DelRule(b []byte, seq uint32, r *Rule) []byte {
	return rule(b, msgDelRule, flagAck, seq, r)
}

func rule(b []byte, typ, flags uint16, seq uint32, r *Rule) []byte {
	w := builder{b}
	w.message(typ, flags, seq, func() {
		var fl uint32
		if r.Invert {
			fl = ruleInvert
		}
		srcLen, dstLen := byte(0), byte(0)
		if r.Src.IsValid() {
			srcLen = byte(r.Src.Bits())
		}
		if r.Dst.IsValid() {
			dstLen = byte(r.Dst.Bits())
		}
		w.b = append(w.b, family(r.V6), dstLen, srcLen, 0, 0, 0, 0, ruleToTable)
		w.b = binary.NativeEndian.AppendUint32(w.b, fl)
		if r.Src.IsValid() {
			w.attr(ruleAttrSrc, r.Src.Addr().AsSlice())
		}
		if r.Dst.IsValid() {
			w.attr(ruleAttrDst, r.Dst.Addr().AsSlice())
		}
		if r.Iif != "" {
			w.attr(ruleAttrIifName, append([]byte(r.Iif), 0))
		}
		w.u32(ruleAttrPriority, r.Priority)
		w.u32(ruleAttrTable, r.Table)
		if r.UIDs {
			w.attr(ruleAttrUIDRange, binary.NativeEndian.AppendUint32(binary.NativeEndian.AppendUint32(nil, r.UIDStart), r.UIDEnd))
		}
		if r.Proto != 0 {
			w.attr(ruleAttrProtocol, []byte{r.Proto})
		}
	})
	return w.b
}

func DumpRoutes(b []byte, seq uint32, v6 bool, table uint32) []byte {
	w := builder{b}
	w.message(msgGetRoute, flagDump, seq, func() {
		short := byte(0)
		if table < 256 {
			short = byte(table)
		}
		w.b = append(w.b, family(v6), 0, 0, 0, short, 0, 0, 0, 0, 0, 0, 0)
		w.u32(attrTable, table)
	})
	return w.b
}

func DumpRules(b []byte, seq uint32, v6 bool) []byte {
	w := builder{b}
	w.message(msgGetRule, flagDump, seq, func() {
		w.b = append(w.b, family(v6), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	})
	return w.b
}

type Message struct {
	Type  uint16
	Flags uint16
	Seq   uint32
	Body  []byte
}

func Split(b []byte) ([]Message, error) {
	var out []Message
	for len(b) > 0 {
		if len(b) < headerLen {
			return nil, ErrReply
		}
		l := int(binary.NativeEndian.Uint32(b))
		if l < headerLen || l > len(b) {
			return nil, ErrReply
		}
		out = append(out, Message{binary.NativeEndian.Uint16(b[4:]), binary.NativeEndian.Uint16(b[6:]), binary.NativeEndian.Uint32(b[8:]), b[headerLen:l]})
		b = b[min((l+3)&^3, len(b)):]
	}
	return out, nil
}

func attrs(b []byte, f func(typ uint16, data []byte)) error {
	for len(b) > 0 {
		if len(b) < 4 {
			return ErrReply
		}
		l := int(binary.NativeEndian.Uint16(b))
		if l < 4 || l > len(b) {
			return ErrReply
		}
		f(binary.NativeEndian.Uint16(b[2:])&0x3fff, b[4:l])
		b = b[min((l+3)&^3, len(b)):]
	}
	return nil
}

func ParseRoute(body []byte) (Route, error) {
	var r Route
	if len(body) < bodyLen {
		return r, ErrReply
	}
	fam, bits, table, kind := body[0], int(body[1]), uint32(body[4]), body[7]
	if fam != familyInet && fam != familyInet6 {
		return r, ErrReply
	}
	r.Table, r.Unreachable = table, kind == routeUnreachable
	var dst netip.Addr
	err := attrs(body[bodyLen:], func(typ uint16, data []byte) {
		switch {
		case typ == attrDst:
			dst, _ = netip.AddrFromSlice(data)
		case typ == attrTable && len(data) == 4:
			r.Table = binary.NativeEndian.Uint32(data)
		case typ == attrPriority && len(data) == 4:
			r.Metric = binary.NativeEndian.Uint32(data)
		case typ == attrOif && len(data) == 4:
			r.Oif = binary.NativeEndian.Uint32(data)
		case typ == attrPrefSrc:
			r.Src, _ = netip.AddrFromSlice(data)
		}
	})
	if err != nil {
		return r, err
	}
	if !dst.IsValid() {
		dst = netip.IPv4Unspecified()
		if fam == familyInet6 {
			dst = netip.IPv6Unspecified()
		}
	}
	if dst.Is6() != (fam == familyInet6) {
		return r, ErrReply
	}
	r.Dst = netip.PrefixFrom(dst, bits)
	if !r.Dst.IsValid() {
		return r, ErrReply
	}
	return r, nil
}

func ParseRule(body []byte) (Rule, error) {
	var r Rule
	if len(body) < bodyLen {
		return r, ErrReply
	}
	if body[0] != familyInet && body[0] != familyInet6 {
		return r, ErrReply
	}
	r.V6, r.Table = body[0] == familyInet6, uint32(body[4])
	srcLen, dstLen := int(body[2]), int(body[1])
	r.Invert = binary.NativeEndian.Uint32(body[8:])&ruleInvert != 0
	err := attrs(body[bodyLen:], func(typ uint16, data []byte) {
		switch {
		case typ == ruleAttrPriority && len(data) == 4:
			r.Priority = binary.NativeEndian.Uint32(data)
		case typ == ruleAttrTable && len(data) == 4:
			r.Table = binary.NativeEndian.Uint32(data)
		case typ == ruleAttrSrc:
			if a, ok := netip.AddrFromSlice(data); ok && a.Is6() == r.V6 {
				r.Src = netip.PrefixFrom(a, srcLen)
			}
		case typ == ruleAttrDst:
			if a, ok := netip.AddrFromSlice(data); ok && a.Is6() == r.V6 {
				r.Dst = netip.PrefixFrom(a, dstLen)
			}
		case typ == ruleAttrIifName:
			r.Iif = strings.TrimRight(string(data), "\x00")
		case typ == ruleAttrUIDRange && len(data) == 8:
			r.UIDs, r.UIDStart, r.UIDEnd = true, binary.NativeEndian.Uint32(data), binary.NativeEndian.Uint32(data[4:])
		case typ == ruleAttrProtocol && len(data) == 1:
			r.Proto = data[0]
		}
	})
	return r, err
}

func IsRoute(m *Message) bool { return m.Type == msgNewRoute }
func IsRule(m *Message) bool  { return m.Type == msgNewRule }
func IsDone(m *Message) bool  { return m.Type == msgDone }

func Interrupted(m *Message) bool { return m.Flags&flagIntr != 0 }

func Errno(m *Message) (int32, bool) {
	if m.Type != msgError || len(m.Body) < 4 {
		return 0, false
	}
	return -int32(binary.NativeEndian.Uint32(m.Body)), true
}

const (
	addrAttrAddress = 1
	addrAttrLocal   = 2
	addrAttrFlags   = 8
	addrPermanent   = 0x80
)

type Addr struct {
	Prefix    netip.Prefix
	Index     uint32
	Permanent bool
}

func DumpAddrs(b []byte, seq uint32, v6 bool) []byte {
	w := builder{b}
	w.message(msgGetAddr, flagDump, seq, func() {
		w.b = append(w.b, family(v6), 0, 0, 0, 0, 0, 0, 0)
	})
	return w.b
}

func IsAddr(m *Message) bool { return m.Type == msgNewAddr }

func ParseAddr(body []byte) (Addr, error) {
	var a Addr
	if len(body) < 8 || body[0] != familyInet && body[0] != familyInet6 {
		return a, ErrReply
	}
	bits, flags := int(body[1]), uint32(body[2])
	a.Index = binary.NativeEndian.Uint32(body[4:])
	var addr, local netip.Addr
	err := attrs(body[8:], func(typ uint16, data []byte) {
		switch {
		case typ == addrAttrAddress:
			addr, _ = netip.AddrFromSlice(data)
		case typ == addrAttrLocal:
			local, _ = netip.AddrFromSlice(data)
		case typ == addrAttrFlags && len(data) == 4:
			flags = binary.NativeEndian.Uint32(data)
		}
	})
	if err != nil {
		return a, err
	}
	if local.IsValid() {
		addr = local
	}
	a.Prefix = netip.PrefixFrom(addr, bits)
	if !a.Prefix.IsValid() || addr.Is6() != (body[0] == familyInet6) {
		return a, ErrReply
	}
	a.Permanent = flags&addrPermanent != 0
	return a, nil
}
