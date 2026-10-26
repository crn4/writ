package filter

import "encoding/binary"

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

type packet struct {
	src, dst [16]byte
	proto    uint8
	sport    uint16
	dport    uint16
	request  bool
	reply    bool
}

func parse(b []byte, p *packet) bool {
	if len(b) < 1 {
		return false
	}
	var l4 []byte
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return false
		}
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:4]))
		if ihl < 20 || total < ihl || total > len(b) || binary.BigEndian.Uint16(b[6:8])&0x3fff != 0 {
			return false
		}
		p.src, p.dst = mapped(b[12:16]), mapped(b[16:20])
		p.proto = b[9]
		l4 = b[ihl:total]
	case 6:
		if len(b) < 40 {
			return false
		}
		total := 40 + int(binary.BigEndian.Uint16(b[4:6]))
		if total > len(b) {
			return false
		}
		copy(p.src[:], b[8:24])
		copy(p.dst[:], b[24:40])
		if v4mapped(&p.src) || v4mapped(&p.dst) {
			return false
		}
		p.proto = b[6]
		l4 = b[40:total]
	default:
		return false
	}
	p.sport, p.dport, p.request, p.reply = 0, 0, false, false
	switch p.proto {
	case protoTCP, protoUDP:
		if len(l4) < 4 {
			return false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		return p.sport != 0 && p.dport != 0
	case protoICMP, protoICMPv6:
		if len(l4) < 8 || (p.proto == protoICMP) != (b[0]>>4 == 4) {
			return false
		}
		echo, reply := uint8(8), uint8(0)
		if p.proto == protoICMPv6 {
			echo, reply = 128, 129
		}
		p.request, p.reply = l4[0] == echo, l4[0] == reply
		id := binary.BigEndian.Uint16(l4[4:6])
		p.sport, p.dport = id, id
		return p.request || p.reply
	}
	return false
}

func v4mapped(a *[16]byte) bool {
	return a[0]|a[1]|a[2]|a[3]|a[4]|a[5]|a[6]|a[7]|a[8]|a[9] == 0 && a[10] == 0xff && a[11] == 0xff
}

func mapped(v4 []byte) [16]byte {
	return [16]byte{10: 0xff, 11: 0xff, 12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}
}
