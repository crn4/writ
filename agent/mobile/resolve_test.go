package mobile

import (
	"context"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"github.com/crn4/writ/params"
	"golang.org/x/net/dns/dnsmessage"
)

func dnsQuery(t *testing.T, id uint16, name string) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	q, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func dnsReply(t *testing.T, id uint16, name string, pad int) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true})
	b.StartQuestions()
	b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	b.StartAnswers()
	for range pad {
		b.AResource(dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{10, 0, 0, 1}})
	}
	r, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func checksumOK(p []byte, v6 bool) bool {
	if v6 {
		u := p[ipv6Header:]
		return fold16(sum(sum(sum(0, p[8:24]), p[24:40]), u)+protoUDP+uint32(len(u))) == 0xffff
	}
	u := p[ipv4Header:]
	return fold16(sum(0, p[:ipv4Header])) == 0xffff && fold16(sum(sum(sum(0, p[12:16]), p[16:20]), u)+protoUDP+uint32(len(u))) == 0xffff
}

func TestPacketsHaveValidChecksums(t *testing.T) {
	q := dnsQuery(t, 7, "corp.example.")
	p4 := udp4(netip.MustParseAddr("100.64.0.3"), netip.MustParseAddr("10.15.12.100"), 50000, 53, q)
	if !checksumOK(p4, false) || binary.BigEndian.Uint16(p4[2:]) != uint16(len(p4)) || p4[9] != protoUDP {
		t.Fatalf("IPv4 %x", p4)
	}
	odd := append(slices.Clone(q), 0)
	p6 := udp6(VirtualDNS(params.ULA{0xfd, 1, 2, 3, 4, 5}).As16(), netip.MustParseAddrPort("[fd01:203:405::9]:5353"), odd)
	if !checksumOK(p6, true) || binary.BigEndian.Uint16(p6[4:]) != uint16(len(p6)-ipv6Header) {
		t.Fatalf("IPv6 %x", p6)
	}
}

func TestRepliesFromTheTunnelAreChecked(t *testing.T) {
	src, dns := netip.MustParseAddr("100.64.0.3"), netip.MustParseAddr("10.15.12.100")
	r := &resolver{ctx: context.Background(), pending: map[uint16]*inflight{}, network: params.ULA{0xfd, 1, 2, 3, 4, 5}}
	r.up.Store(&upstream{servers: []netip.Addr{dns}, src: src})
	q := dnsQuery(t, 0x1234, "corp.example.")
	w := &inflight{id: 0x1234, query: q, servers: []netip.Addr{dns}, limit: 512, done: make(chan []byte, 1)}
	reply := func(id uint16, name string, from netip.Addr, port uint16, pad int) []byte {
		return udp4(from, src, 53, port, dnsReply(t, id, name, pad))
	}
	if r.fromTunnel(reply(0x1234, "corp.example.", dns, 50000, 1)) {
		t.Fatal("a reply taken with nothing in flight")
	}
	r.pending[50000] = w
	r.waiting.Store(1)
	fragment := reply(0x1234, "corp.example.", dns, 50000, 1)
	fragment[6] |= 0x20
	for _, c := range []struct {
		name string
		p    []byte
	}{
		{"another id", reply(0x4321, "corp.example.", dns, 50000, 1)},
		{"another question", reply(0x1234, "other.example.", dns, 50000, 1)},
		{"another server", reply(0x1234, "corp.example.", netip.MustParseAddr("10.15.12.200"), 50000, 1)},
		{"another port", reply(0x1234, "corp.example.", dns, 50001, 1)},
		{"a fragment", fragment},
		{"a query, not a reply", udp4(dns, src, 53, 50000, q)},
		{"to another address", udp4(dns, netip.MustParseAddr("100.64.0.4"), 53, 50000, dnsReply(t, 0x1234, "corp.example.", 1))},
		{"from another port", udp4(dns, src, 5353, 50000, dnsReply(t, 0x1234, "corp.example.", 1))},
		{"truncated", reply(0x1234, "corp.example.", dns, 50000, 1)[:ipv4Header+udpHeader+6]},
	} {
		if r.fromTunnel(c.p) {
			t.Errorf("%s: taken", c.name)
		}
	}
	if len(w.done) != 0 {
		t.Fatal("a rejected reply was delivered")
	}
	if !r.fromTunnel(reply(0x1234, "corp.example.", dns, 50000, 40)) || len(w.done) != 0 {
		t.Fatal("a reply over the client's size was delivered")
	}
	good := dnsReply(t, 0x1234, "corp.example.", 1)
	if !r.fromTunnel(udp4(dns, src, 53, 50000, good)) {
		t.Fatal("the matching reply was not taken")
	}
	if got := <-w.done; !slices.Equal(got, good) {
		t.Fatalf("delivered %x", got)
	}
}

func TestQueriesFromTheSystemAreTaken(t *testing.T) {
	network := params.ULA{0xfd, 1, 2, 3, 4, 5}
	s := DefaultSettings()
	r := newResolver(context.Background(), network, []byte("writ"), &s, noChoice)
	virtual := VirtualDNS(network)
	client := netip.MustParseAddrPort("[fd01:203:405::9]:5353")
	q := dnsQuery(t, 9, "a.example.")
	toVirtual := udp6(client.Addr().As16(), netip.AddrPortFrom(virtual, 53), q)
	binary.BigEndian.PutUint16(toVirtual[40:], 5353)
	for _, c := range []struct {
		name string
		p    []byte
		want bool
	}{
		{"another address", udp6(client.Addr().As16(), netip.MustParseAddrPort("[fd01:203:405::54]:53"), q), false},
		{"another port", func() []byte { p := slices.Clone(toVirtual); binary.BigEndian.PutUint16(p[42:], 54); return p }(), false},
		{"IPv4", udp4(netip.MustParseAddr("100.64.0.3"), netip.MustParseAddr("100.64.0.53"), 5353, 53, q), false},
		{"a short UDP length", func() []byte { p := slices.Clone(toVirtual); binary.BigEndian.PutUint16(p[44:], 9); return p }(), true},
		{"a UDP length past the packet", func() []byte { p := slices.Clone(toVirtual); binary.BigEndian.PutUint16(p[44:], 2000); return p }(), true},
	} {
		if got := r.fromSystem(c.p); got != c.want {
			t.Errorf("%s: taken %v", c.name, got)
		}
	}
	if len(r.slots) != 0 {
		t.Fatal("a dropped query holds a slot")
	}
}
