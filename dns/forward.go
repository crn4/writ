package dns

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
)

func wire(name string) []byte {
	var b []byte
	for _, l := range strings.Split(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

var kept = func() [][]byte {
	names := []string{"localhost", "local", "home.arpa", "internal", "10.in-addr.arpa", "168.192.in-addr.arpa", "127.in-addr.arpa", "0.in-addr.arpa",
		"254.169.in-addr.arpa", "255.255.255.255.in-addr.arpa", "c.f.ip6.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa",
		"b.e.f.ip6.arpa", "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa"}
	for i := 16; i < 32; i++ {
		names = append(names, strconv.Itoa(i)+".172.in-addr.arpa")
	}
	for i := 64; i < 128; i++ {
		names = append(names, strconv.Itoa(i)+".100.in-addr.arpa")
	}
	out := make([][]byte, len(names))
	for i, n := range names {
		out[i] = wire(n)
	}
	return out
}()

func (q *query) under(suffix []byte) bool {
	if q.nameLen < len(suffix) || !bytes.Equal(q.name[q.nameLen-len(suffix):q.nameLen], suffix) {
		return false
	}
	cut := q.nameLen - len(suffix)
	if cut == 0 {
		return true
	}
	for i := range q.nlabels {
		if int(q.labels[i]) == cut {
			return true
		}
	}
	return false
}

func Forwardable(in []byte) bool {
	if len(in) < headerLen || in[2]&0x80 != 0 {
		return false
	}
	var q query
	if q.parse(in) != rcodeOK || q.edns && q.version != 0 || q.qtype == typeAXFR || q.qtype == typeIXFR {
		return false
	}
	for _, s := range kept {
		if q.under(s) {
			return false
		}
	}
	return true
}

func question(b []byte) (*query, []byte, bool) {
	if len(b) < headerLen || b[4] != 0 || b[5] != 1 {
		return nil, nil, false
	}
	q := &query{}
	n, ok := q.parseName(b[headerLen:])
	end := headerLen + n + 4
	if !ok || end > len(b) {
		return nil, nil, false
	}
	return q, b[end-4 : end], true
}

func SameQuestion(query, reply []byte) bool {
	a, at, ok1 := question(query)
	b, bt, ok2 := question(reply)
	return ok1 && ok2 && a.nameLen == b.nameLen && bytes.Equal(a.name[:a.nameLen], b.name[:b.nameLen]) && bytes.Equal(at, bt)
}

func skipName(b []byte, i int) (int, bool) {
	for i < len(b) {
		l := int(b[i])
		switch {
		case l == 0:
			return i + 1, true
		case l&0xc0 == 0xc0:
			return i + 2, i+2 <= len(b)
		case l&0xc0 != 0:
			return 0, false
		}
		i += 1 + l
	}
	return 0, false
}

const (
	typeNS    = 2
	typeMX    = 15
	typeSRV   = 33
	typeCNAME = 5
	typeDNAME = 39
	typeSVCB  = 64
	typeHTTPS = 65
	hintV4    = 4
	hintV6    = 6
)

func readName(b []byte, i int) ([]byte, bool) {
	var out []byte
	for hops := 0; hops < 32 && i < len(b); {
		l := int(b[i])
		switch {
		case l == 0:
			return append(out, 0), len(out) < maxName
		case l&0xc0 == 0xc0:
			if i+2 > len(b) {
				return nil, false
			}
			i = int(binary.BigEndian.Uint16(b[i:]) & 0x3fff)
			hops++
			continue
		case l&0xc0 != 0 || i+1+l > len(b):
			return nil, false
		}
		out = append(out, byte(l))
		for _, c := range b[i+1 : i+1+l] {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
		}
		i += 1 + l
	}
	return nil, false
}

func keptName(name []byte) bool {
	for _, s := range kept {
		if len(name) < len(s) || !bytes.Equal(name[len(name)-len(s):], s) {
			continue
		}
		cut := len(name) - len(s)
		for i := 0; i <= cut; i += 1 + int(name[i]) {
			if i == cut {
				return true
			}
		}
	}
	return false
}

func hints(rdata []byte, f func(netip.Addr) bool) (bool, bool) {
	if len(rdata) < 3 {
		return false, false
	}
	i, ok := skipName(rdata, 2)
	if !ok {
		return false, false
	}
	for i < len(rdata) {
		if i+4 > len(rdata) {
			return false, false
		}
		key, n := binary.BigEndian.Uint16(rdata[i:]), int(binary.BigEndian.Uint16(rdata[i+2:]))
		i += 4
		if i+n > len(rdata) {
			return false, false
		}
		v := rdata[i : i+n]
		switch key {
		case hintV4:
			for ; len(v) >= 4; v = v[4:] {
				if f(netip.AddrFrom4([4]byte(v[:4]))) {
					return true, true
				}
			}
		case hintV6:
			for ; len(v) >= 16; v = v[16:] {
				if f(netip.AddrFrom16([16]byte(v[:16])).Unmap()) {
					return true, true
				}
			}
		}
		i += n
	}
	return false, true
}

func Unsafe(reply []byte, inside func(netip.Addr) bool) bool {
	return check(reply, inside, true)
}

func check(reply []byte, inside func(netip.Addr) bool, names bool) bool {
	if len(reply) < headerLen {
		return true
	}
	qd := int(binary.BigEndian.Uint16(reply[4:]))
	rr := int(binary.BigEndian.Uint16(reply[6:])) + int(binary.BigEndian.Uint16(reply[8:])) + int(binary.BigEndian.Uint16(reply[10:]))
	i := headerLen
	for range qd {
		var ok bool
		if i, ok = skipName(reply, i); !ok || i+4 > len(reply) {
			return true
		}
		i += 4
	}
	for range rr {
		var ok bool
		if i, ok = skipName(reply, i); !ok || i+10 > len(reply) {
			return true
		}
		typ, n := binary.BigEndian.Uint16(reply[i:]), int(binary.BigEndian.Uint16(reply[i+8:]))
		i += 10
		if i+n > len(reply) {
			return true
		}
		switch typ {
		case typeA:
			if n != 4 || inside(netip.AddrFrom4([4]byte(reply[i:i+4]))) {
				return true
			}
		case typeAAAA:
			if n != 16 || inside(netip.AddrFrom16([16]byte(reply[i:i+16])).Unmap()) {
				return true
			}
		case typeCNAME, typeDNAME, typeNS, typeMX, typeSRV:
			if !names {
				break
			}
			skip := 0
			switch typ {
			case typeMX:
				skip = 2
			case typeSRV:
				skip = 6
			}
			if skip >= n {
				return true
			}
			name, ok := readName(reply, i+skip)
			if !ok || keptName(name) {
				return true
			}
		case typeSVCB, typeHTTPS:
			if bad, ok := hints(reply[i:i+n], inside); bad || !ok {
				return true
			}
		}
		i += n
	}
	return false
}
