package mobile

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/params"
	"golang.org/x/net/dns/dnsmessage"
)

func noChoice() bool { return false }

func TestParseSystemDNS(t *testing.T) {
	network := params.ULA{0xfd, 1, 2, 3, 4, 5}
	r := newResolver(context.Background(), network, []byte("writ"), new(DefaultSettings()), noChoice)
	for _, c := range []struct {
		name    string
		in      []string
		want    []string
		dropped int
	}{
		{"none", nil, nil, 0},
		{"IPv4 and IPv6", []string{"192.168.0.1", "2a02:8109::1"}, []string{"192.168.0.1:53", "[2a02:8109::1]:53"}, 0},
		{"link-local with a numeric zone", []string{"fe80::e:8fff:fef8:3ac%12"}, []string{"[fe80::e:8fff:fef8:3ac%12]:53"}, 0},
		{"Java's long form", []string{"fe80:0:0:0:0:0:0:1%12"}, []string{"[fe80::1%12]:53"}, 0},
		{"a mapped IPv4", []string{"::ffff:192.168.0.1"}, []string{"192.168.0.1:53"}, 0},
		{"twice", []string{"192.168.0.1", "192.168.0.1"}, []string{"192.168.0.1:53"}, 0},
		{"over the limit", []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"}, []string{"10.0.0.1:53", "10.0.0.2:53", "10.0.0.3:53", "10.0.0.4:53"}, 0},
		{"junk", []string{"resolver.example"}, nil, 1},
		{"a port", []string{"192.168.0.1:53"}, nil, 1},
		{"unspecified", []string{"0.0.0.0"}, nil, 1},
		{"loopback", []string{"127.0.0.1"}, nil, 1},
		{"loopback IPv6", []string{"::1"}, nil, 1},
		{"multicast", []string{"ff02::fb"}, nil, 1},
		{"a carrier's resolver in 100.64.0.0/10", []string{"100.64.0.53"}, []string{"100.64.0.53:53"}, 0},
		{"the network's prefix", []string{"fd01:203:405::53"}, nil, 1},
		{"bad ones dropped, good ones kept", []string{"0.0.0.0", "192.168.0.1", "fd01:203:405::35", "ff02::1"}, []string{"192.168.0.1:53"}, 3},
	} {
		dropped := r.setSystem(c.in)
		if len(dropped) != c.dropped {
			t.Errorf("%s: dropped %v", c.name, dropped)
		}
		var got []string
		if s := r.system.Load(); s != nil {
			for _, a := range s.servers {
				got = append(got, a.String())
			}
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
			continue
		}
		for i := range got {
			if got[i] != c.want[i] {
				t.Errorf("%s: %v, want %v", c.name, got, c.want)
			}
		}
	}
}

func TestSettingsSystemWait(t *testing.T) {
	s := DefaultSettings()
	if s.DNSSystemWait <= 0 || s.DNSSystemMax != 4 || s.Validate() != nil {
		t.Fatal("the default system resolvers")
	}
	for _, edit := range []func(*Settings){
		func(s *Settings) { s.DNSSystemWait = 0 },
		func(s *Settings) { s.DNSSystemMax = 0 },
		func(s *Settings) { s.DNSSystemMax = 17 },
	} {
		s := DefaultSettings()
		edit(&s)
		if s.Validate() == nil {
			t.Fatalf("%+v", s)
		}
	}
}

type fakeResolver struct {
	c      *net.UDPConn
	asked  atomic.Int32
	edns   atomic.Int32
	answer atomic.Value
}

func newFakeResolver(t *testing.T) *fakeResolver {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeResolver{c: c}
	f.answer.Store("good")
	t.Cleanup(func() { c.Close() })
	go f.serve()
	return f
}

func (f *fakeResolver) addr() netip.AddrPort { return f.c.LocalAddr().(*net.UDPAddr).AddrPort() }

func (f *fakeResolver) serve() {
	buf := make([]byte, 1500)
	for {
		n, from, err := f.c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		f.asked.Add(1)
		var m dnsmessage.Message
		if m.Unpack(buf[:n]) != nil || len(m.Questions) != 1 {
			continue
		}
		for _, a := range m.Additionals {
			if a.Header.Type == dnsmessage.TypeOPT {
				f.edns.Store(int32(a.Header.Class))
			}
		}
		q := m.Questions[0]
		id := m.ID
		addr := [4]byte{93, 184, 215, 14}
		mode := f.answer.Load().(string)
		switch mode {
		case "silent":
			continue
		case "rebind":
			addr = [4]byte{100, 64, 0, 5}
		case "other question":
			q.Name = dnsmessage.MustNewName("other.example.")
		case "wrong id first":
			f.c.WriteToUDPAddrPort(build(id^1, q, [4]byte{203, 0, 113, 66}), from)
		case "short":
			f.c.WriteToUDPAddrPort(buf[:2], from)
			continue
		case "too big":
			f.c.WriteToUDPAddrPort(buildSized(id, q, addr, dns.MaxReply+1), from)
			continue
		case "cname inside":
			f.c.WriteToUDPAddrPort(buildCNAME(id, q, "printer.home.arpa."), from)
			continue
		case "not a response":
			out := build(id, q, addr)
			out[2] &^= 0x80
			f.c.WriteToUDPAddrPort(out, from)
			continue
		}
		f.c.WriteToUDPAddrPort(build(id, q, addr), from)
	}
}

func build(id uint16, q dnsmessage.Question, a [4]byte) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true})
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: a})
	out, _ := b.Finish()
	return out
}

func buildPadded(id uint16, q dnsmessage.Question, a [4]byte, n int) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true})
	b.EnableCompression()
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	for i := range n {
		b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{a[0], a[1], a[2], byte(i)}})
	}
	out, _ := b.Finish()
	return out
}

func buildSized(id uint16, q dnsmessage.Question, a [4]byte, size int) []byte {
	records := 0
	for len(buildPadded(id, q, a, records))+13+255 < size {
		records++
	}
	base := len(buildPadded(id, q, a, records))
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true})
	b.EnableCompression()
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	for i := range records {
		b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{a[0], a[1], a[2], byte(i)}})
	}
	b.TXTResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.TXTResource{TXT: []string{strings.Repeat("x", size-base-13)}})
	out, _ := b.Finish()
	return out
}

func buildCNAME(id uint16, q dnsmessage.Question, target string) []byte {
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true})
	b.StartQuestions()
	b.Question(q)
	b.StartAnswers()
	b.CNAMEResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(target)})
	out, _ := b.Finish()
	return out
}

func (s *sink) address(id uint16) ([4]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.got {
		var m dnsmessage.Message
		if len(p) > ipv6Header+udpHeader && m.Unpack(p[ipv6Header+udpHeader:]) == nil && m.ID == id {
			for _, a := range m.Answers {
				if r, ok := a.Body.(*dnsmessage.AResource); ok {
					return r.A, true
				}
			}
		}
	}
	return [4]byte{}, false
}

func TestSystemForwarding(t *testing.T) {
	network := params.ULA{0xfd, 1, 2, 3, 4, 5}
	s := DefaultSettings()
	s.DNSSystemWait = config.Duration(slow * 300 * time.Millisecond)
	var mu sync.Mutex
	chosen := false
	r := newResolver(context.Background(), network, []byte("writ"), &s, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return chosen
	})
	dev := &sink{}
	tp := &tap{Device: dev, hooks: r, frames: make(chan *frame, 8), free: make(chan *frame, 8), closed: make(chan struct{})}
	for range 8 {
		tp.free <- &frame{buf: make([]byte, tapOffset+1400)}
	}
	r.attach(tp)
	f := newFakeResolver(t)
	client := netip.MustParseAddrPort("[fd01:203:405::9]:5353")
	id := uint16(0)
	ask := func(name string) uint16 {
		t.Helper()
		id++
		p := udp6(client.Addr().As16(), netip.AddrPortFrom(VirtualDNS(network), 53), dnsQuery(t, id, name))
		binary.BigEndian.PutUint16(p[40:], client.Port())
		if !r.fromSystem(p) {
			t.Fatalf("%s not taken", name)
		}
		return id
	}
	answered := func(id uint16, want dnsmessage.RCode) {
		t.Helper()
		deadline := time.Now().Add(slow * 2 * time.Second)
		for time.Now().Before(deadline) {
			if rc, ok := dev.answers()[id]; ok {
				if rc != want {
					t.Fatalf("query %d: %v, want %v", id, rc, want)
				}
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("query %d not answered", id)
	}
	sent := func(want int32) {
		t.Helper()
		if got := f.asked.Load(); got != want {
			t.Fatalf("the system resolver was asked %d times, want %d", got, want)
		}
	}

	answered(ask("example.com."), dnsmessage.RCodeServerFailure)
	sent(0)
	if mode, _ := r.mode(); mode != "server" {
		t.Fatalf("mode %s without system resolvers", mode)
	}

	r.system.Store(&systemDNS{servers: []netip.AddrPort{f.addr()}})
	if mode, servers := r.mode(); mode != "system" || len(servers) != 1 || servers[0] != "127.0.0.1" {
		t.Fatalf("mode %s %v", mode, servers)
	}
	answered(ask("example.com."), dnsmessage.RCodeSuccess)
	sent(1)

	for _, name := range []string{"srv.t1.writ.internal.", "printer.home.arpa.", "5.0.64.100.in-addr.arpa.", "router.local.", "a.internal."} {
		ask(name)
	}
	time.Sleep(slow * 100 * time.Millisecond)
	sent(1)

	for _, c := range []struct {
		mode string
		want dnsmessage.RCode
	}{
		{"rebind", dnsmessage.RCodeServerFailure},
		{"other question", dnsmessage.RCodeServerFailure},
		{"not a response", dnsmessage.RCodeServerFailure},
		{"silent", dnsmessage.RCodeServerFailure},
		{"too big", dnsmessage.RCodeServerFailure},
		{"short", dnsmessage.RCodeServerFailure},
		{"cname inside", dnsmessage.RCodeServerFailure},
		{"wrong id first", dnsmessage.RCodeSuccess},
	} {
		f.answer.Store(c.mode)
		id := ask("example.com.")
		answered(id, c.want)
		if c.mode == "wrong id first" {
			if a, ok := dev.address(id); !ok || a != [4]byte{93, 184, 215, 14} {
				t.Fatalf("the answer to another id was taken: %v", a)
			}
		}
	}

	silent := newFakeResolver(t)
	silent.answer.Store("silent")
	r.system.Store(&systemDNS{servers: []netip.AddrPort{silent.addr(), f.addr()}})
	before := f.asked.Load()
	start := time.Now()
	answered(ask("example.com."), dnsmessage.RCodeSuccess)
	if f.asked.Load() != before+1 || time.Since(start) > time.Duration(s.DNSSystemWait) {
		t.Fatalf("a silent first resolver kept the second from being asked within the wait: %v", time.Since(start))
	}
	r.system.Store(&systemDNS{servers: []netip.AddrPort{f.addr()}})
	f.answer.Store("good")

	big := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 77, RecursionDesired: true})
	big.StartQuestions()
	big.Question(dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	big.StartAdditionals()
	var opt dnsmessage.ResourceHeader
	opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, false)
	big.OPTResource(opt, dnsmessage.OPTResource{})
	edns, err := big.Finish()
	if err != nil {
		t.Fatal(err)
	}
	p := udp6(client.Addr().As16(), netip.AddrPortFrom(VirtualDNS(network), 53), edns)
	binary.BigEndian.PutUint16(p[40:], client.Port())
	r.fromSystem(p)
	answered(77, dnsmessage.RCodeSuccess)
	if got := f.edns.Load(); got != dns.UDPSize {
		t.Fatalf("the system resolver was asked for %d bytes", got)
	}

	mu.Lock()
	chosen = true
	mu.Unlock()
	before = f.asked.Load()
	answered(ask("example.com."), dnsmessage.RCodeServerFailure)
	sent(before)
	if mode, _ := r.mode(); mode != "server" {
		t.Fatalf("mode %s with a gateway chosen", mode)
	}
	r.up.Store(&upstream{servers: []netip.Addr{netip.MustParseAddr("10.15.12.100")}, src: netip.MustParseAddr("100.64.0.3")})
	ask("example.com.")
	time.Sleep(slow * 100 * time.Millisecond)
	sent(before)
}

func TestAskRefuses(t *testing.T) {
	q := dnsQuery(t, 1, "example.com.")
	for _, c := range []struct {
		name  string
		reply func(id uint16) []byte
	}{
		{"two bytes", func(id uint16) []byte { return []byte{byte(id >> 8), byte(id)} }},
		{"a header only", func(id uint16) []byte { return []byte{byte(id >> 8), byte(id), 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0} }},
	} {
		c := c
		srv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			buf := make([]byte, 1500)
			n, from, err := srv.ReadFromUDPAddrPort(buf)
			if err != nil || n < 2 {
				return
			}
			srv.WriteToUDPAddrPort(c.reply(binary.BigEndian.Uint16(buf)), from)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), slow*300*time.Millisecond)
		got := ask(ctx, append([]byte(nil), q...), srv.LocalAddr().(*net.UDPAddr).AddrPort(), dns.MaxReply)
		cancel()
		srv.Close()
		if got != nil {
			t.Errorf("%s: taken %x", c.name, got)
		}
	}
}

func TestSizedReply(t *testing.T) {
	q := dnsmessage.Question{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	if n := len(buildSized(1, q, [4]byte{93, 184, 215, 14}, dns.MaxReply+1)); n != dns.MaxReply+1 {
		t.Fatalf("the reply has %d bytes", n)
	}
}
