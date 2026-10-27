package dns

import (
	"bytes"
	"encoding/binary"
)

const (
	headerLen = 12
	MaxReply  = 512
	UDPSize   = 1232

	typeA    = 1
	typeAAAA = 28
	typeOPT  = 41
	typeIXFR = 251
	typeAXFR = 252
	classIN  = 1

	flagQR = 0x8000
	flagAA = 0x0400
	flagRD = 0x0100

	rcodeOK       = 0
	rcodeFormErr  = 1
	rcodeServFail = 2
	rcodeNXDomain = 3
	rcodeNotImp   = 4
	rcodeRefused  = 5
	badVersHigh   = 1
)

type query struct {
	id       uint16
	rd       bool
	opcode   uint16
	question []byte
	qtype    uint16
	name     [maxName]byte
	nameLen  int
	labels   [maxName / 2]uint8
	nlabels  int
	ldh      bool
	edns     bool
	version  uint8
}

var ldh = func() (t [256]bool) {
	for c := 'a'; c <= 'z'; c++ {
		t[c] = true
	}
	for c := '0'; c <= '9'; c++ {
		t[c] = true
	}
	t['-'] = true
	return t
}()

func (q *query) parseName(b []byte) (int, bool) {
	q.ldh = true
	i := 0
	for {
		if i >= len(b) {
			return 0, false
		}
		l := int(b[i])
		if l&0xc0 != 0 {
			return 0, false
		}
		if q.nameLen+1+l > maxName || i+1+l > len(b) {
			return 0, false
		}
		if l == 0 {
			q.name[q.nameLen] = 0
			q.nameLen++
			return i + 1, true
		}
		q.labels[q.nlabels] = uint8(q.nameLen)
		q.nlabels++
		q.name[q.nameLen] = byte(l)
		for j := range l {
			c := b[i+1+j]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			q.ldh = q.ldh && ldh[c]
			q.name[q.nameLen+1+j] = c
		}
		q.nameLen += 1 + l
		i += 1 + l
	}
}

func (q *query) parseOPT(b []byte) bool {
	if len(b) < 11 || b[0] != 0 || binary.BigEndian.Uint16(b[1:]) != typeOPT {
		return false
	}
	q.edns, q.version = true, b[6]
	return int(binary.BigEndian.Uint16(b[9:]))+11 == len(b)
}

func (q *query) parse(b []byte) uint16 {
	flags := binary.BigEndian.Uint16(b[2:])
	q.rd, q.opcode = flags&flagRD != 0, (flags>>11)&0xf
	if q.opcode != 0 {
		return rcodeNotImp
	}
	qd, an, ns, ar := binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:]), binary.BigEndian.Uint16(b[8:]), binary.BigEndian.Uint16(b[10:])
	if qd != 1 || an != 0 || ns != 0 || ar > 1 {
		return rcodeFormErr
	}
	n, ok := q.parseName(b[headerLen:])
	end := headerLen + n + 4
	if !ok || end > len(b) {
		return rcodeFormErr
	}
	q.question = b[headerLen:end]
	q.qtype = binary.BigEndian.Uint16(b[end-4:])
	if binary.BigEndian.Uint16(b[end-2:]) != classIN {
		return rcodeRefused
	}
	if ar == 1 && !q.parseOPT(b[end:]) || ar == 0 && end != len(b) {
		return rcodeFormErr
	}
	return rcodeOK
}

func (q *query) relative(zone []byte) ([]byte, bool) {
	if q.nameLen < len(zone) || !bytes.Equal(q.name[q.nameLen-len(zone):q.nameLen], zone) {
		return nil, false
	}
	cut := q.nameLen - len(zone)
	inZone := cut == 0
	for i := range q.nlabels {
		if int(q.labels[i]) == cut {
			inZone = true
		}
	}
	return q.name[:cut], inZone
}

func reversedKey(dst *[maxName]byte, rel []byte, labels []uint8) []byte {
	n := 0
	for i := len(labels) - 1; i >= 0; i-- {
		off := int(labels[i])
		if off >= len(rel) {
			continue
		}
		if n > 0 {
			dst[n] = sep
			n++
		}
		l := int(rel[off])
		n += copy(dst[n:], rel[off+1:off+1+l])
	}
	return dst[:n]
}

func header(out []byte, q *query, rcode uint16, aa bool, qd, an int) {
	flags := uint16(flagQR) | q.opcode<<11 | rcode&0xf
	if q.rd {
		flags |= flagRD
	}
	if aa {
		flags |= flagAA
	}
	binary.BigEndian.PutUint16(out[0:], q.id)
	binary.BigEndian.PutUint16(out[2:], flags)
	binary.BigEndian.PutUint16(out[4:], uint16(qd))
	binary.BigEndian.PutUint16(out[6:], uint16(an))
	binary.BigEndian.PutUint16(out[8:], 0)
	ar := 0
	if q.edns {
		ar = 1
	}
	binary.BigEndian.PutUint16(out[10:], uint16(ar))
}

func appendOPT(out []byte, high uint8) []byte {
	return append(out, 0, 0, typeOPT, UDPSize>>8, UDPSize&0xff, high, 0, 0, 0, 0, 0)
}

func Respond(t *Table, zone, in, out []byte) []byte {
	out = out[:0]
	if len(in) < headerLen || in[2]&0x80 != 0 {
		return nil
	}
	var q query
	q.id = binary.BigEndian.Uint16(in)
	rcode := q.parse(in)
	if rcode == rcodeFormErr || rcode == rcodeNotImp {
		q.edns = false
		out = out[:headerLen]
		header(out, &q, rcode, false, 0, 0)
		return out
	}
	high := uint8(0)
	var e *entry
	if rcode == rcodeOK && q.edns && q.version != 0 {
		high = badVersHigh
	} else if rcode == rcodeOK {
		rcode, e = q.answer(t, zone)
	}
	an := 0
	if e != nil {
		an = 1
	}
	out = out[:headerLen]
	header(out, &q, rcode, high == 0 && (rcode == rcodeOK || rcode == rcodeNXDomain), 1, an)
	out = append(out, q.question...)
	if e != nil {
		out = append(out, 0xc0, headerLen)
		var rdata []byte
		if q.qtype == typeA {
			out = binary.BigEndian.AppendUint16(out, typeA)
			rdata = e.v4[:]
		} else {
			out = binary.BigEndian.AppendUint16(out, typeAAAA)
			rdata = e.v6[:]
		}
		out = binary.BigEndian.AppendUint16(out, classIN)
		out = binary.BigEndian.AppendUint32(out, t.ttl)
		out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
		out = append(out, rdata...)
	}
	if q.edns {
		out = appendOPT(out, high)
	}
	return out
}

func (q *query) answer(t *Table, zone []byte) (uint16, *entry) {
	rel, in := q.relative(zone)
	if !in {
		return rcodeRefused, nil
	}
	if q.qtype == typeAXFR || q.qtype == typeIXFR {
		return rcodeRefused, nil
	}
	if t == nil {
		return rcodeServFail, nil
	}
	if !q.ldh {
		return rcodeNXDomain, nil
	}
	var buf [maxName]byte
	k := reversedKey(&buf, rel, q.labels[:q.nlabels])
	switch f, e := t.find(k); {
	case f == none:
		return rcodeNXDomain, nil
	case f == exact && q.qtype == typeAAAA, f == exact && q.qtype == typeA && e.hasIPv4:
		return rcodeOK, e
	}
	return rcodeOK, nil
}
