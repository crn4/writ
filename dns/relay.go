package dns

import (
	"encoding/binary"
	"net/netip"
)

func Local(zone, in []byte) bool {
	if len(in) < headerLen || in[2]&0x80 != 0 {
		return true
	}
	var q query
	if q.parse(in) != rcodeOK {
		return true
	}
	_, inZone := q.relative(zone)
	return inZone
}

func Relayable(in []byte) bool {
	if len(in) < headerLen || in[2]&0x80 != 0 {
		return false
	}
	var q query
	return q.parse(in) == rcodeOK && !(q.edns && q.version != 0) && q.qtype != typeAXFR && q.qtype != typeIXFR
}

func ReplySize(in []byte) int {
	var q query
	if len(in) < headerLen || q.parse(in) != rcodeOK || !q.edns {
		return MaxReply
	}
	end := headerLen + len(q.question)
	size := int(binary.BigEndian.Uint16(in[end+3:]))
	return min(max(size, MaxReply), UDPSize)
}

func Clamp(in []byte) {
	var q query
	if len(in) < headerLen || q.parse(in) != rcodeOK || !q.edns {
		return
	}
	end := headerLen + len(q.question)
	if binary.BigEndian.Uint16(in[end+3:]) > UDPSize {
		binary.BigEndian.PutUint16(in[end+3:], UDPSize)
	}
}

func Rebinds(reply []byte, inside func(netip.Addr) bool) bool {
	return check(reply, inside, false)
}

func ServFail(in, out []byte) []byte {
	out = out[:0]
	var q query
	if len(in) < headerLen || q.parse(in) != rcodeOK {
		return nil
	}
	q.id = binary.BigEndian.Uint16(in)
	out = out[:headerLen]
	header(out, &q, rcodeServFail, false, 1, 0)
	out = append(out, q.question...)
	if q.edns {
		out = appendOPT(out, 0)
	}
	return out
}

func Negative(reply []byte) bool {
	if len(reply) < headerLen || reply[2]&0x80 == 0 {
		return false
	}
	rcode := reply[3] & 0x0f
	return rcode == rcodeNXDomain || rcode == rcodeOK && binary.BigEndian.Uint16(reply[6:]) == 0
}
