package dnsd

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var seenID atomic.Uint32

func fakeUpstream(t *testing.T, mode string) uint16 {
	t.Helper()
	var pc net.PacketConn
	var l net.Listener
	var port uint16
	var err error
	for range 20 {
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		port = netip.MustParseAddrPort(pc.LocalAddr().String()).Port()
		if l, err = net.Listen("tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port).String()); err == nil {
			break
		}
		pc.Close()
		pc = nil
	}
	if pc == nil {
		t.Fatalf("no port free for both UDP and TCP: %v", err)
	}
	t.Cleanup(func() { pc.Close(); l.Close() })
	answer := func(q []byte) []byte {
		r := append([]byte(nil), q...)
		r[2] |= 0x80
		switch mode {
		case "wrongq":
			r[13]++
		case "noqr":
			r[2] &^= 0x80
		case "big":
			r = append(r, make([]byte, 700)...)
		case "rebind":
			binary.BigEndian.PutUint16(r[6:], 1)
			r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 100, 64, 0, 5)
		}
		return r
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			seenID.Store(uint32(binary.BigEndian.Uint16(buf)))
			if mode == "silent" {
				continue
			}
			if mode == "badid" {
				r := answer(buf[:n])
				r[0] ^= 0xff
				pc.WriteTo(r, from)
			}
			pc.WriteTo(answer(buf[:n]), from)
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var n [2]byte
				if _, err := io.ReadFull(c, n[:]); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(n[:]))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				r := answer(q)
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
			}()
		}
	}()
	return port
}

func upstream(port uint16) *Upstream {
	return &Upstream{Resolvers: []netip.Addr{netip.MustParseAddr("127.0.0.1")}, V4: netip.MustParseAddr("127.0.0.1"), Port: port,
		Network: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}, Timeout: 500 * time.Millisecond}
}

func askUDP(t *testing.T, u *net.UDPConn, q []byte, wait time.Duration) []byte {
	t.Helper()
	c, err := net.DialUDP("udp", nil, u.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

func TestForward(t *testing.T) {
	s, u, l := start(t, 4, time.Second)
	external := query(0x4242, "example", "com")
	if r := askUDP(t, u, external, 2*time.Second); r == nil || rcode(t, r, 0x4242) != 5 {
		t.Fatalf("an external name without an exit: %x", r)
	}
	s.SetUpstream(upstream(fakeUpstream(t, "ok")))
	r := askUDP(t, u, external, 2*time.Second)
	if r == nil || rcode(t, r, 0x4242) != 0 || string(r[12:]) != string(external[12:]) {
		t.Fatalf("forwarded over UDP: %x", r)
	}
	first := seenID.Load()
	if askUDP(t, u, external, 2*time.Second) == nil || first == 0x4242 && seenID.Load() == 0x4242 {
		t.Fatal("the client's query id went upstream unchanged")
	}
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r := exchangeTCP(t, c, query(7, "example", "org")); rcode(t, r, 7) != 0 {
		t.Fatalf("forwarded over TCP: %x", r)
	}
	if r := askUDP(t, u, query(9, "host", "writ", "internal"), 2*time.Second); r == nil || rcode(t, r, 9) != 2 {
		t.Fatalf("a network name went upstream: %x", r)
	}
	if r := askUDP(t, u, query(10, "printer", "local"), 2*time.Second); r == nil || rcode(t, r, 10) != 5 {
		t.Fatalf("a local name went upstream: %x", r)
	}
	s.SetUpstream(nil)
	if r := askUDP(t, u, external, 2*time.Second); r == nil || rcode(t, r, 0x4242) != 5 {
		t.Fatal("forwarding outlived the exit")
	}
}

func TestForwardRefusesBadAnswers(t *testing.T) {
	for _, mode := range []string{"wrongq", "noqr"} {
		s, u, _ := start(t, 4, time.Second)
		s.SetUpstream(upstream(fakeUpstream(t, mode)))
		if r := askUDP(t, u, query(1, "example", "com"), 1500*time.Millisecond); r != nil {
			t.Fatalf("%s: an answer that does not match was passed on: %x", mode, r)
		}
	}
	s, u, _ := start(t, 4, time.Second)
	s.SetUpstream(upstream(fakeUpstream(t, "badid")))
	if r := askUDP(t, u, query(3, "example", "com"), 2*time.Second); r == nil || rcode(t, r, 3) != 0 {
		t.Fatalf("a spoofed id before the real answer: %x", r)
	}
}

func TestForwardSources(t *testing.T) {
	up := upstream(53)
	up.V6 = netip.MustParseAddr("fd01:203:405::9")
	up.Network = append(up.Network, netip.MustParsePrefix("fd01:203:405::/48"))
	for _, c := range []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1", true}, {"192.168.1.5", true}, {"::1", true}, {"fd01:203:405::9", true},
		{"100.64.0.7", false}, {"fd01:203:405::7", false}, {"::ffff:100.64.0.7", false},
	} {
		if up.allowed(netip.MustParseAddr(c.addr)) != c.ok {
			t.Errorf("%s: got %v", c.addr, !c.ok)
		}
	}
	up.Local = func(a netip.Addr) bool { return a == netip.MustParseAddr("192.168.1.5") }
	for addr, ok := range map[string]bool{"192.168.1.5": true, "192.168.1.6": false, "fd01:203:405::9": true, "100.64.0.7": false} {
		if up.allowed(netip.MustParseAddr(addr)) != ok {
			t.Errorf("only the host's addresses: %s got %v", addr, !ok)
		}
	}
}

func TestForwardLargeTCP(t *testing.T) {
	s, _, l := start(t, 4, time.Second)
	s.SetUpstream(upstream(fakeUpstream(t, "big")))
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if r := exchangeTCP(t, c, query(7, "example", "org")); len(r) < 700 || rcode(t, r, 7) != 0 {
		t.Fatalf("a large answer over TCP: %d bytes", len(r))
	}
}

func TestForwardDropsNetworkAddresses(t *testing.T) {
	s, u, _ := start(t, 4, time.Second)
	s.SetUpstream(upstream(fakeUpstream(t, "rebind")))
	if r := askUDP(t, u, query(4, "example", "com"), 1500*time.Millisecond); r != nil {
		t.Fatalf("an answer pointing into the network was passed on: %x", r)
	}
}

func TestCloseCancelsForwarding(t *testing.T) {
	s, u, _ := start(t, 4, time.Second)
	up := upstream(fakeUpstream(t, "silent"))
	up.Timeout = 30 * time.Second
	s.SetUpstream(up)
	c, err := net.DialUDP("udp", nil, u.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	c.Write(query(5, "example", "com"))
	time.Sleep(200 * time.Millisecond)
	started := time.Now()
	s.Close()
	if d := time.Since(started); d > 2*time.Second {
		t.Fatalf("close waited %v for a silent upstream", d)
	}
}

func TestStaleStopsTheResolverLoop(t *testing.T) {
	for _, c := range []struct {
		name   string
		stream bool
		stale  bool
		replan bool
		dials  int32
	}{
		{"udp, fresh", false, false, false, 2},
		{"udp, stale during the first resolver", false, true, false, 1},
		{"udp, an equal upstream applied again during the first resolver", false, false, true, 2},
		{"tcp, fresh", true, false, false, 2},
		{"tcp, stale during the first resolver", true, true, false, 1},
		{"tcp, an equal upstream applied again during the first resolver", true, false, true, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, u, l := start(t, 4, time.Second)
			up := upstream(53)
			up.Resolvers = []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1")}
			var dials atomic.Int32
			up.Control = func(string, string, syscall.RawConn) error {
				if dials.Add(1) == 1 && c.stale {
					s.SetUpstream(nil)
				}
				if dials.Load() == 1 && c.replan {
					again := *up
					s.SetUpstream(&again)
				}
				return errors.New("refused by the test")
			}
			s.SetUpstream(up)
			if c.stream {
				conn, err := net.Dial("tcp", l.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				q := query(7, "example", "org")
				if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
					t.Fatal(err)
				}
				if !closedByServer(t, conn) {
					t.Fatal("an answer without a resolver")
				}
			} else if r := askUDP(t, u, query(7, "example", "org"), time.Second); r != nil {
				t.Fatalf("an answer without a resolver: %x", r)
			}
			if n := dials.Load(); n != c.dials {
				t.Fatalf("%d resolvers dialled, want %d", n, c.dials)
			}
		})
	}
}

func TestStaleDropsALateReply(t *testing.T) {
	for _, stream := range []bool{false, true} {
		s, u, l := start(t, 4, time.Second)
		up := upstream(fakeUpstream(t, "ok"))
		var dials atomic.Int32
		up.Control = func(string, string, syscall.RawConn) error {
			dials.Add(1)
			s.SetUpstream(nil)
			return nil
		}
		s.SetUpstream(up)
		if stream {
			conn, err := net.Dial("tcp", l.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			q := query(7, "example", "org")
			if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
				t.Fatal(err)
			}
			if !closedByServer(t, conn) {
				t.Fatal("tcp: an answer passed on after the node went stale")
			}
		} else if r := askUDP(t, u, query(7, "example", "org"), time.Second); r != nil {
			t.Fatalf("udp: an answer passed on after the node went stale: %x", r)
		}
		if n := dials.Load(); n != 1 {
			t.Fatalf("stream %v: %d dials", stream, n)
		}
	}
}
