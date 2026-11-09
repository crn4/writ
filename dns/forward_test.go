package dns

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func asked(name string, qtype uint16) []byte {
	b := make([]byte, headerLen)
	binary.BigEndian.PutUint16(b, 0x1234)
	binary.BigEndian.PutUint16(b[2:], flagRD)
	binary.BigEndian.PutUint16(b[4:], 1)
	b = append(b, wire(name)...)
	b = binary.BigEndian.AppendUint16(b, qtype)
	return binary.BigEndian.AppendUint16(b, classIN)
}

func TestForwardable(t *testing.T) {
	for _, c := range []struct {
		name  string
		qtype uint16
		ok    bool
	}{
		{"example.com", typeA, true},
		{"www.Example.COM", typeAAAA, true},
		{"db.acme.internal", typeA, false},
		{"acme.internal", typeA, false},
		{"printer.local", typeA, false},
		{"localhost", typeA, false},
		{"router.home.arpa", typeA, false},
		{"9.0.64.100.in-addr.arpa", 12, false},
		{"1.0.127.100.in-addr.arpa", 12, false},
		{"1.0.128.100.in-addr.arpa", 12, true},
		{"1.1.168.192.in-addr.arpa", 12, false},
		{"1.1.20.172.in-addr.arpa", 12, false},
		{"1.1.32.172.in-addr.arpa", 12, true},
		{"8.8.8.8.in-addr.arpa", 12, true},
		{"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.5.0.4.0.3.0.2.0.1.0.d.f.ip6.arpa", 12, false},
		{"example.com", typeAXFR, false},
	} {
		if got := Forwardable(asked(c.name, c.qtype)); got != c.ok {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	q := asked("example.com", typeA)
	if Forwardable(q[:len(q)-1]) {
		t.Error("a cut query")
	}
	r := append([]byte(nil), q...)
	r[2] |= 0x80
	if Forwardable(r) {
		t.Error("a response")
	}
}

func TestSameQuestion(t *testing.T) {
	q := asked("example.com", typeA)
	r := asked("EXAMPLE.com", typeA)
	binary.BigEndian.PutUint16(r[6:], 1)
	if !SameQuestion(q, r) {
		t.Fatal("case or answer count changed the question")
	}
	if SameQuestion(q, asked("example.org", typeA)) || SameQuestion(q, asked("example.com", typeAAAA)) || SameQuestion(q, r[:12]) {
		t.Fatal("a different question matched")
	}
}

func TestUnsafe(t *testing.T) {
	r := asked("example.com", typeA)
	r[2] |= 0x80
	binary.BigEndian.PutUint16(r[6:], 2)
	r = append(r, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 5, 0, 6, 3, 'w', 'w', 'w', 0xc0, 12)
	r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 100, 64, 0, 5)
	inNet := func(a netip.Addr) bool { return netip.MustParsePrefix("100.64.0.0/10").Contains(a) }
	if !Unsafe(r, inNet) {
		t.Fatal("a network address after a CNAME was missed")
	}
	if Unsafe(r, func(netip.Addr) bool { return false }) {
		t.Fatal("matched nothing but said yes")
	}
	if !Unsafe(r[:len(r)-2], func(netip.Addr) bool { return false }) {
		t.Fatal("a cut answer passed")
	}
	more := append([]byte(nil), r...)
	binary.BigEndian.PutUint16(more[6:], 3)
	if !Unsafe(more, func(netip.Addr) bool { return false }) {
		t.Fatal("an answer promising more records than it carries passed")
	}
	cname := asked("evil.com", typeA)
	cname[2] |= 0x80
	binary.BigEndian.PutUint16(cname[6:], 1)
	target := wire("db.acme.internal")
	cname = append(cname, 0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 5, 0, byte(len(target)))
	cname = append(cname, target...)
	if !Unsafe(cname, func(netip.Addr) bool { return false }) {
		t.Fatal("a CNAME into the network's zone passed")
	}
	for _, rec := range []struct {
		typ  byte
		head []byte
	}{{33, []byte{0, 1, 0, 1, 0x1f, 0x90}}, {15, []byte{0, 10}}, {2, nil}} {
		m := asked("example.com", uint16(rec.typ))
		m[2] |= 0x80
		binary.BigEndian.PutUint16(m[6:], 1)
		rd := append(append([]byte(nil), rec.head...), wire("svc.acme.internal")...)
		m = append(m, 0xc0, 12, 0, rec.typ, 0, 1, 0, 0, 0, 5, 0, byte(len(rd)))
		m = append(m, rd...)
		if !Unsafe(m, func(netip.Addr) bool { return false }) {
			t.Fatalf("type %d pointing into the network's zone passed", rec.typ)
		}
		ok := append(append([]byte(nil), rec.head...), wire("svc.example.org")...)
		m = append(m[:len(m)-len(rd)-2], 0, byte(len(ok)))
		m = append(m, ok...)
		if Unsafe(m, func(netip.Addr) bool { return false }) {
			t.Fatalf("a harmless type %d failed", rec.typ)
		}
	}
	https := asked("example.com", 65)
	https[2] |= 0x80
	binary.BigEndian.PutUint16(https[6:], 1)
	rdata := append([]byte{0, 1, 0}, 0, 4, 0, 4, 100, 64, 0, 7)
	https = append(https, 0xc0, 12, 0, 65, 0, 1, 0, 0, 0, 5, 0, byte(len(rdata)))
	https = append(https, rdata...)
	if !Unsafe(https, inNet) {
		t.Fatal("an ipv4hint into the network passed")
	}
	if Unsafe(https, func(netip.Addr) bool { return false }) {
		t.Fatal("a harmless HTTPS record failed")
	}
	six := asked("example.com", typeAAAA)
	six[2] |= 0x80
	binary.BigEndian.PutUint16(six[6:], 1)
	six = append(six, 0xc0, 12, 0, 28, 0, 1, 0, 0, 0, 5, 0, 16)
	six = append(six, netip.MustParseAddr("fd01:203:405::9").AsSlice()...)
	if !Unsafe(six, func(a netip.Addr) bool { return a.Is6() && a.As16()[0] == 0xfd }) {
		t.Fatal("an IPv6 network address was missed")
	}
}

func TestNegative(t *testing.T) {
	reply := func(rcode byte, answers uint16) []byte {
		r := asked("example.com", typeA)
		r[2] |= 0x80
		r[3] = 0xa0 | rcode
		binary.BigEndian.PutUint16(r[6:], answers)
		return r
	}
	nx := reply(rcodeNXDomain, 0)
	query := asked("example.com", typeA)
	query[3] |= rcodeNXDomain
	for _, c := range []struct {
		name string
		b    []byte
		want bool
	}{
		{"no such name", nx, true},
		{"no such name after an alias", reply(rcodeNXDomain, 1), true},
		{"no data", reply(rcodeOK, 0), true},
		{"an answer", reply(rcodeOK, 1), false},
		{"a failure", reply(rcodeServFail, 0), false},
		{"refused", reply(rcodeRefused, 0), false},
		{"a query, not a reply", query, false},
		{"a short header", nx[:headerLen-1], false},
	} {
		if got := Negative(c.b); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
