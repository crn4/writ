package dns

import (
	"encoding/binary"
	"strings"
	"testing"
)

type rec struct {
	path []string
	v6   byte
	v4   byte
}

func table(recs ...rec) *Table {
	t := newTable([]byte("writ"), 5)
	for _, r := range recs {
		t.begin()
		for _, l := range r.path {
			t.label([]byte(l))
		}
		t.end([16]byte{0: 0xfd, 15: r.v6}, r.v4 != 0, [4]byte{100, 64, 0, r.v4})
	}
	t.seal()
	return t
}

var zone = Zone([]byte("writ"))

type ask struct {
	name    string
	qtype   uint16
	class   uint16
	flags   uint16
	qd, ar  uint16
	opt     []byte
	trailer []byte
	raw     []byte
}

func wireName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		if l == "" {
			continue
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

func (a ask) bytes() []byte {
	if a.raw != nil {
		return a.raw
	}
	if a.qtype == 0 {
		a.qtype = typeAAAA
	}
	if a.class == 0 {
		a.class = classIN
	}
	if a.qd == 0 {
		a.qd = 1
	}
	if a.opt != nil && a.ar == 0 {
		a.ar = 1
	}
	b := []byte{0xbe, 0xef}
	b = binary.BigEndian.AppendUint16(b, a.flags)
	b = binary.BigEndian.AppendUint16(b, a.qd)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, 0)
	b = binary.BigEndian.AppendUint16(b, a.ar)
	b = append(b, wireName(a.name)...)
	b = binary.BigEndian.AppendUint16(b, a.qtype)
	b = binary.BigEndian.AppendUint16(b, a.class)
	b = append(b, a.opt...)
	return append(b, a.trailer...)
}

func opt(version uint8, rdata ...byte) []byte {
	b := []byte{0, 0, typeOPT, 0x10, 0, 0, version, 0, 0}
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

type reply struct {
	rcode    int
	aa, rd   bool
	qd, an   int
	ar       int
	question []byte
	addr     []byte
	ttl      uint32
	optSize  uint16
}

func parseReply(t *testing.T, in, b []byte) reply {
	t.Helper()
	if len(b) < headerLen || binary.BigEndian.Uint16(b) != binary.BigEndian.Uint16(in) || b[2]&0x80 == 0 {
		t.Fatalf("header: %x", b)
	}
	flags := binary.BigEndian.Uint16(b[2:])
	r := reply{rcode: int(flags & 0xf), aa: flags&flagAA != 0, rd: flags&flagRD != 0,
		qd: int(binary.BigEndian.Uint16(b[4:])), an: int(binary.BigEndian.Uint16(b[6:])), ar: int(binary.BigEndian.Uint16(b[10:]))}
	rest := b[headerLen:]
	if r.qd == 1 {
		n := len(wireNameOf(rest)) + 4
		r.question, rest = rest[:n], rest[n:]
	}
	if r.an == 1 {
		if rest[0] != 0xc0 || rest[1] != headerLen {
			t.Fatalf("answer name: %x", rest)
		}
		r.ttl = binary.BigEndian.Uint32(rest[6:])
		n := int(binary.BigEndian.Uint16(rest[10:]))
		r.addr, rest = rest[12:12+n], rest[12+n:]
	}
	if r.ar == 1 {
		if len(rest) != 11 || rest[0] != 0 || binary.BigEndian.Uint16(rest[1:]) != typeOPT {
			t.Fatalf("opt: %x", rest)
		}
		r.optSize = binary.BigEndian.Uint16(rest[3:])
		r.rcode |= int(rest[5]) << 4
		rest = rest[11:]
	}
	if len(rest) != 0 {
		t.Fatalf("trailing reply bytes: %x", rest)
	}
	return r
}

func wireNameOf(b []byte) []byte {
	i := 0
	for b[i] != 0 {
		i += 1 + int(b[i])
	}
	return b[:i+1]
}

func TestRespond(t *testing.T) {
	deep := make([]string, 0, 8)
	for i := range 3 {
		deep = append(deep, strings.Repeat(string(rune('a'+i)), 63))
	}
	deep = append(deep, strings.Repeat("x", 255-15-3*64-1))
	tb := table(
		rec{[]string{"t1", "srv"}, 1, 9},
		rec{[]string{"t1", "cli"}, 2, 0},
		rec{[]string{"t1", "eu", "gw"}, 3, 0},
		rec{[]string{"user", "alice", "phone"}, 4, 0},
		rec{[]string{"t1", "twin"}, 5, 0},
		rec{[]string{"t1", "twin"}, 6, 0},
		rec{deep, 7, 0},
		rec{append(append([]string{}, deep[:3]...), strings.Repeat("y", 255-15-3*64)), 8, 0},
	)
	deepName := strings.Join([]string{deep[3], deep[2], deep[1], deep[0], "writ", "internal"}, ".")
	tooDeep := strings.Join([]string{strings.Repeat("y", 255-15-3*64), deep[2], deep[1], deep[0], "writ", "internal"}, ".")
	if len(deepName) != 253 || len(wireName(deepName)) != 255 || len(wireName(tooDeep)) != 256 {
		t.Fatalf("deep names: %d %d", len(deepName), len(wireName(tooDeep)))
	}
	v6 := func(b byte) []byte { a := [16]byte{0: 0xfd, 15: b}; return a[:] }
	for _, c := range []struct {
		name  string
		ask   ask
		table *Table
		rcode int
		addr  []byte
		aa    bool
		drop  bool
		edns  bool
	}{
		{"an address", ask{name: "srv.t1.writ.internal"}, tb, rcodeOK, v6(1), true, false, false},
		{"another case", ask{name: "SrV.T1.wRiT.INTERNAL"}, tb, rcodeOK, v6(1), true, false, false},
		{"an IPv4 address", ask{name: "srv.t1.writ.internal", qtype: typeA}, tb, rcodeOK, []byte{100, 64, 0, 9}, true, false, false},
		{"no IPv4 address", ask{name: "cli.t1.writ.internal", qtype: typeA}, tb, rcodeOK, nil, true, false, false},
		{"another type", ask{name: "srv.t1.writ.internal", qtype: 15}, tb, rcodeOK, nil, true, false, false},
		{"a deeper area", ask{name: "gw.eu.t1.writ.internal"}, tb, rcodeOK, v6(3), true, false, false},
		{"a personal device", ask{name: "phone.alice.user.writ.internal"}, tb, rcodeOK, v6(4), true, false, false},
		{"a name of 253 characters", ask{name: deepName}, tb, rcodeOK, v6(7), true, false, false},
		{"an area", ask{name: "t1.writ.internal"}, tb, rcodeOK, nil, true, false, false},
		{"an inner area", ask{name: "eu.t1.writ.internal"}, tb, rcodeOK, nil, true, false, false},
		{"the network", ask{name: "writ.internal"}, tb, rcodeOK, nil, true, false, false},
		{"an unknown name", ask{name: "db.t1.writ.internal"}, tb, rcodeNXDomain, nil, true, false, false},
		{"a name below a node", ask{name: "x.srv.t1.writ.internal"}, tb, rcodeNXDomain, nil, true, false, false},
		{"a prefix of a name", ask{name: "sr.t1.writ.internal"}, tb, rcodeNXDomain, nil, true, false, false},
		{"a prefix of an area", ask{name: "srv.t.writ.internal"}, tb, rcodeNXDomain, nil, true, false, false},
		{"a duplicate name", ask{name: "twin.t1.writ.internal"}, tb, rcodeNXDomain, nil, true, false, false},
		{"another network", ask{name: "srv.t1.other.internal"}, tb, rcodeRefused, nil, false, false, false},
		{"a label ending in the network name", ask{name: "srv.t1.xwrit.internal"}, tb, rcodeRefused, nil, false, false, false},
		{"outside", ask{name: "example.com"}, tb, rcodeRefused, nil, false, false, false},
		{"the zone inside a label", ask{raw: append([]byte{1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 6, 'x', 4, 'w', 'r', 'i', 't', 8, 'i', 'n', 't', 'e', 'r', 'n', 'a', 'l', 0}, 0, 28, 0, 1)}, tb, rcodeRefused, nil, false, false, false},
		{"the root", ask{name: "."}, tb, rcodeRefused, nil, false, false, false},
		{"not fresh", ask{name: "srv.t1.writ.internal"}, nil, rcodeServFail, nil, false, false, false},
		{"not fresh, outside", ask{name: "example.com"}, nil, rcodeRefused, nil, false, false, false},
		{"not fresh, a zone transfer", ask{name: "writ.internal", qtype: typeAXFR}, nil, rcodeRefused, nil, false, false, false},
		{"a separator inside a label", ask{raw: append(append([]byte{1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 6, 't', '1', 0, 's', 'r', 'v'}, wireName("writ.internal")...), 0, 28, 0, 1)}, tb, rcodeNXDomain, nil, true, false, false},
		{"an underscore", ask{name: "_srv.t1.writ.internal"}, tb, rcodeNXDomain, nil, true, false, false},
		{"a zone transfer", ask{name: "writ.internal", qtype: typeAXFR}, tb, rcodeRefused, nil, false, false, false},
		{"an incremental transfer", ask{name: "writ.internal", qtype: typeIXFR}, tb, rcodeRefused, nil, false, false, false},
		{"another class", ask{name: "srv.t1.writ.internal", class: 3}, tb, rcodeRefused, nil, false, false, false},
		{"recursion desired", ask{name: "srv.t1.writ.internal", flags: flagRD}, tb, rcodeOK, v6(1), true, false, false},
		{"EDNS", ask{name: "srv.t1.writ.internal", opt: opt(0)}, tb, rcodeOK, v6(1), true, false, true},
		{"EDNS with options", ask{name: "srv.t1.writ.internal", opt: opt(0, 0, 10, 0, 2, 1, 2)}, tb, rcodeOK, v6(1), true, false, true},
		{"EDNS version 1", ask{name: "srv.t1.writ.internal", opt: opt(1)}, tb, 16, nil, false, false, true},
		{"EDNS, not fresh", ask{name: "srv.t1.writ.internal", opt: opt(0)}, nil, rcodeServFail, nil, false, false, true},
		{"an EDNS length past the end", ask{name: "srv.t1.writ.internal", opt: opt(0)[:10]}, tb, rcodeFormErr, nil, false, false, false},
		{"an EDNS record with rdata cut", ask{name: "srv.t1.writ.internal", opt: append(opt(0)[:9], 0, 4, 1)}, tb, rcodeFormErr, nil, false, false, false},
		{"an additional record that is not EDNS", ask{name: "srv.t1.writ.internal", ar: 1, opt: []byte{0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0}}, tb, rcodeFormErr, nil, false, false, false},
		{"an EDNS record with a name", ask{name: "srv.t1.writ.internal", opt: append([]byte{1, 'a'}, opt(0)...)}, tb, rcodeFormErr, nil, false, false, false},
		{"two questions", ask{name: "srv.t1.writ.internal", qd: 2}, tb, rcodeFormErr, nil, false, false, false},
		{"two additional records", ask{name: "srv.t1.writ.internal", ar: 2}, tb, rcodeFormErr, nil, false, false, false},
		{"trailing bytes", ask{name: "srv.t1.writ.internal", trailer: []byte{0}}, tb, rcodeFormErr, nil, false, false, false},
		{"another opcode", ask{name: "srv.t1.writ.internal", flags: 2 << 11}, tb, rcodeNotImp, nil, false, false, false},
		{"a response", ask{name: "srv.t1.writ.internal", flags: flagQR}, tb, 0, nil, false, true, false},
		{"a short header", ask{raw: []byte{1, 2, 3}}, tb, 0, nil, false, true, false},
		{"no question", ask{raw: []byte{1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}}, tb, rcodeFormErr, nil, false, false, false},
		{"a compressed question", ask{raw: []byte{1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 28, 0, 1}}, tb, rcodeFormErr, nil, false, false, false},
		{"a label past the end", ask{raw: []byte{1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 5, 'a'}}, tb, rcodeFormErr, nil, false, false, false},
		{"no type", ask{raw: append([]byte{1, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}, wireName("writ.internal")...)}, tb, rcodeFormErr, nil, false, false, false},
		{"a name of 256 bytes", ask{name: tooDeep}, tb, rcodeFormErr, nil, false, false, false},
	} {
		in := c.ask.bytes()
		var buf [MaxReply]byte
		out := Respond(c.table, zone, in, buf[:])
		if c.drop {
			if out != nil {
				t.Errorf("%s: answered %x", c.name, out)
			}
			continue
		}
		r := parseReply(t, in, out)
		if r.rcode != c.rcode || r.aa != c.aa || string(r.addr) != string(c.addr) {
			t.Errorf("%s: rcode %d aa %v addr %x, want %d %v %x", c.name, r.rcode, r.aa, r.addr, c.rcode, c.aa, c.addr)
		}
		if (r.ar == 1) != c.edns || c.edns && r.optSize != UDPSize {
			t.Errorf("%s: EDNS %d %d", c.name, r.ar, r.optSize)
		}
		if r.rd != (c.ask.flags&flagRD != 0) {
			t.Errorf("%s: recursion desired not echoed", c.name)
		}
		if c.rcode != rcodeFormErr && c.rcode != rcodeNotImp && string(r.question) != string(in[headerLen:headerLen+len(r.question)]) || r.qd == 1 && len(r.question) == 0 {
			t.Errorf("%s: question %x", c.name, r.question)
		}
		if c.addr != nil && r.ttl != 5 {
			t.Errorf("%s: ttl %d", c.name, r.ttl)
		}
		if len(out) > MaxReply || &out[0] != &buf[0] {
			t.Errorf("%s: the reply left the buffer", c.name)
		}
	}
}

func TestTableKeepsLongNamesOut(t *testing.T) {
	tb := table(rec{[]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 48)}, 1, 0})
	if tb.Len() != 0 {
		t.Fatal("a name of 256 bytes is in the table")
	}
	tb = table(rec{[]string{strings.Repeat("a", 63), strings.Repeat("b", 63), strings.Repeat("c", 63), strings.Repeat("d", 47)}, 1, 0})
	if tb.Len() != 1 {
		t.Fatal("a name of 255 bytes is not in the table")
	}
}

func TestNames(t *testing.T) {
	var none *Table
	for range none.Names() {
		t.Fatal("a missing table has names")
	}
	tb := table(rec{[]string{"user", "alice", "laptop"}, 1, 0}, rec{[]string{"office", "printer"}, 2, 3}, rec{[]string{"nas"}, 4, 0})
	want := map[string]byte{"laptop.alice.user.writ.internal": 1, "printer.office.writ.internal": 2, "nas.writ.internal": 4}
	n := 0
	for name, v6 := range tb.Names() {
		if v, ok := want[name]; !ok || v6 != [16]byte{0: 0xfd, 15: v} {
			t.Fatalf("%s %x", name, v6)
		}
		n++
	}
	if n != len(want) {
		t.Fatalf("%d names", n)
	}
	for range tb.Names() {
		break
	}
}

func TestRespondAllocs(t *testing.T) {
	tb := table(rec{[]string{"t1", "srv"}, 1, 9})
	in := ask{name: "srv.t1.writ.internal", opt: opt(0)}.bytes()
	var buf [MaxReply]byte
	if n := testing.AllocsPerRun(100, func() { Respond(tb, zone, in, buf[:]) }); n != 0 {
		t.Fatalf("%v allocations per reply", n)
	}
}

func bigTable(n int) *Table {
	t := newTable([]byte("writ"), 5)
	for i := range n {
		t.begin()
		t.label([]byte("area"))
		t.label([]byte{'n', byte('a' + i%26), byte('a' + i/26%26), byte('a' + i/676%26)})
		t.end([16]byte{0: 0xfd, 14: byte(i >> 8), 15: byte(i)}, false, [4]byte{})
	}
	t.seal()
	return t
}

func BenchmarkRespond(b *testing.B) {
	tb := bigTable(10000)
	in := ask{name: "nbcd.area.writ.internal", opt: opt(0)}.bytes()
	var buf [MaxReply]byte
	b.ReportAllocs()
	for b.Loop() {
		Respond(tb, zone, in, buf[:])
	}
}

func BenchmarkRespond256(b *testing.B) {
	tb := bigTable(256)
	var buf [MaxReply]byte
	for _, c := range []struct {
		name  string
		query []byte
		an    uint16
		rcode byte
	}{
		{"aaaa", ask{name: "nbja.area.writ.internal", opt: opt(0)}.bytes(), 1, rcodeOK},
		{"nodata", ask{name: "nbja.area.writ.internal", qtype: typeA, opt: opt(0)}.bytes(), 0, rcodeOK},
		{"miss", ask{name: "nzzz.area.writ.internal", opt: opt(0)}.bytes(), 0, rcodeNXDomain},
	} {
		out := Respond(tb, zone, c.query, buf[:])
		if len(out) < headerLen || binary.BigEndian.Uint16(out[6:]) != c.an || out[3]&0xf != c.rcode {
			b.Fatalf("%s: reply %x", c.name, out)
		}
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Respond(tb, zone, c.query, buf[:])
			}
		})
	}
}

func BenchmarkBuild256(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		bigTable(256)
	}
}

func BenchmarkBuild(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		bigTable(10000)
	}
}

func FuzzRespond(f *testing.F) {
	tb := table(rec{[]string{"t1", "srv"}, 1, 9}, rec{[]string{"user", "alice", "phone"}, 4, 0})
	f.Add(ask{name: "srv.t1.writ.internal"}.bytes())
	f.Add(ask{name: "phone.alice.user.writ.internal", qtype: typeA, opt: opt(0, 0, 10, 0, 0)}.bytes())
	f.Add(ask{name: "t1.writ.internal", opt: opt(1)}.bytes())
	f.Add(ask{name: "example.com", flags: flagRD}.bytes())
	f.Fuzz(func(t *testing.T, in []byte) {
		var buf [MaxReply]byte
		out := Respond(tb, zone, in, buf[:])
		if out == nil {
			return
		}
		r := parseReply(t, in, out)
		if r.an == 1 {
			var q query
			if q.parse(in) != rcodeOK {
				t.Fatal("an answer to a malformed query")
			}
			rel, _ := q.relative(zone)
			var kb [maxName]byte
			f, e := tb.find(reversedKey(&kb, rel, q.labels[:q.nlabels]))
			if f != exact || string(r.addr) != string(e.v6[:]) && string(r.addr) != string(e.v4[:]) {
				t.Fatalf("an answer for a name not in the table: %x", in)
			}
		}
	})
}
