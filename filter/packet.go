package filter

import "encoding/binary"

const (
	protoICMP     = 1
	protoTCP      = 6
	protoUDP      = 17
	protoFragment = 44
	protoICMPv6   = 58

	whole = 0
	first = 1
	later = 2

	minL4    = 8
	minTCP   = 20
	minPorts = 4

	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

type offender struct {
	src, dst     [16]byte
	proto        uint8
	sport, dport uint16
}

type packet struct {
	src, dst [16]byte
	proto    uint8
	sport    uint16
	dport    uint16
	flags    uint8
	request  bool
	reply    bool
	options  bool
	frag     uint8
	id       uint32
	err      bool
	in       offender
}

func parse(b []byte, p *packet) bool {
	if len(b) < 1 {
		return false
	}
	p.sport, p.dport, p.flags, p.request, p.reply, p.options, p.frag, p.id, p.err = 0, 0, 0, false, false, false, whole, 0, false
	var l4 []byte
	v4 := b[0]>>4 == 4
	switch b[0] >> 4 {
	case 4:
		if len(b) < 20 {
			return false
		}
		ihl := int(b[0]&0x0f) * 4
		total := int(binary.BigEndian.Uint16(b[2:4]))
		if ihl < 20 || total < ihl || total > len(b) {
			return false
		}
		p.src, p.dst = mapped(b[12:16]), mapped(b[16:20])
		p.proto, p.options = b[9], ihl > 20
		p.id = uint32(binary.BigEndian.Uint16(b[4:6]))
		switch fo := binary.BigEndian.Uint16(b[6:8]); {
		case fo&0x1fff != 0:
			p.frag = later
			return true
		case fo&0x2000 != 0:
			p.frag = first
		}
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
		if p.proto == protoFragment {
			if len(l4) < 8 {
				return false
			}
			off, more := binary.BigEndian.Uint16(l4[2:4])>>3, l4[3]&1 != 0
			p.proto, p.id = l4[0], binary.BigEndian.Uint32(l4[4:8])
			l4 = l4[8:]
			switch {
			case off != 0:
				p.frag = later
				return p.proto != protoFragment
			case more:
				p.frag = first
			}
		}
	default:
		return false
	}
	return transport(l4, p, v4)
}

func transport(l4 []byte, p *packet, v4 bool) bool {
	switch p.proto {
	case protoTCP, protoUDP:
		if p.proto == protoTCP {
			if len(l4) < minTCP {
				return false
			}
			f := l4[13]
			p.flags = f&(tcpFIN|tcpRST) | f&^(f>>3)&tcpSYN
		} else if len(l4) < minPorts || p.frag == first && len(l4) < minL4 {
			return false
		}
		p.sport, p.dport = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		return p.sport != 0 && p.dport != 0
	case protoICMP, protoICMPv6:
		if len(l4) < minL4 || (p.proto == protoICMP) != v4 {
			return false
		}
		if errorType(l4[0], v4) {
			p.err = true
			return p.frag == whole && offending(l4[minL4:], &p.in, v4)
		}
		var id uint16
		if p.request, p.reply, id = echoOf(l4, v4); !p.request && !p.reply {
			return false
		}
		p.sport, p.dport = id, id
		return true
	}
	return false
}

func echoOf(l4 []byte, v4 bool) (request, reply bool, id uint16) {
	req, rep := uint8(8), uint8(0)
	if !v4 {
		req, rep = 128, 129
	}
	return l4[0] == req, l4[0] == rep, binary.BigEndian.Uint16(l4[4:6])
}

func errorType(t uint8, v4 bool) bool {
	if v4 {
		return t == 3 || t == 11 || t == 12
	}
	return t >= 1 && t <= 4
}

func offending(b []byte, o *offender, v4 bool) bool {
	var l4 []byte
	if v4 {
		if len(b) < 20 || b[0]>>4 != 4 {
			return false
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl || binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return false
		}
		o.src, o.dst, o.proto = mapped(b[12:16]), mapped(b[16:20]), b[9]
		l4 = b[ihl:]
	} else {
		if len(b) < 40 || b[0]>>4 != 6 {
			return false
		}
		copy(o.src[:], b[8:24])
		copy(o.dst[:], b[24:40])
		if v4mapped(&o.src) || v4mapped(&o.dst) {
			return false
		}
		o.proto = b[6]
		l4 = b[40:]
	}
	if len(l4) < minL4 {
		return false
	}
	switch o.proto {
	case protoTCP, protoUDP:
		o.sport, o.dport = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		return o.sport != 0 && o.dport != 0
	case protoICMP, protoICMPv6:
		if (o.proto == protoICMP) != v4 {
			return false
		}
		request, reply, id := echoOf(l4, v4)
		o.sport, o.dport = id, id
		return request || reply
	}
	return false
}

func v4mapped(a *[16]byte) bool {
	return a[0]|a[1]|a[2]|a[3]|a[4]|a[5]|a[6]|a[7]|a[8]|a[9] == 0 && a[10] == 0xff && a[11] == 0xff
}

func mapped(v4 []byte) [16]byte {
	return [16]byte{10: 0xff, 11: 0xff, 12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}
}
