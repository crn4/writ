package dnsd

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"

	"github.com/crn4/writ/dns"
)

var zone = dns.Zone([]byte("writ"))

func query(id uint16, name ...string) []byte {
	b := []byte{byte(id >> 8), byte(id), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range name {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0, 0, 28, 0, 1)
}

func rcode(t *testing.T, b []byte, id uint16) int {
	t.Helper()
	if len(b) < 12 || binary.BigEndian.Uint16(b) != id || b[2]&0x80 == 0 {
		t.Fatalf("reply %x", b)
	}
	return int(b[3] & 0xf)
}

func start(t *testing.T, clients int, idle time.Duration) (*Server, *net.UDPConn, *net.TCPListener) {
	t.Helper()
	s, err := New(Config{Zone: zone, Clients: clients, Idle: idle, Pause: time.Millisecond, Inflight: 4})
	if err != nil {
		t.Fatal(err)
	}
	u, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Serve(u, l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s, u, l
}

func exchangeTCP(t *testing.T, c net.Conn, q []byte) []byte {
	t.Helper()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		t.Fatal(err)
	}
	var n [2]byte
	if _, err := io.ReadFull(c, n[:]); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, binary.BigEndian.Uint16(n[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		t.Fatal(err)
	}
	return b
}

func closedByServer(t *testing.T, c net.Conn) bool {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Read(make([]byte, 1))
	return err == io.EOF
}

func TestNewRefuses(t *testing.T) {
	for _, c := range []Config{{Clients: 1, Idle: time.Second, Pause: 1}, {Zone: zone, Idle: time.Second, Pause: 1}, {Zone: zone, Clients: 1, Pause: 1}, {Zone: zone, Clients: 1, Idle: time.Second}} {
		if _, err := New(c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

func TestUDP(t *testing.T) {
	_, u, _ := start(t, 1, time.Second)
	c, err := net.DialUDP("udp", nil, u.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 600)
	for _, q := range [][]byte{{1, 2, 0x80}, make([]byte, MaxQuery+1)} {
		c.Write(q)
	}
	c.Write(query(7, "srv", "writ", "internal"))
	n, err := c.Read(buf)
	if err != nil || rcode(t, buf[:n], 7) != 2 {
		t.Fatalf("a query while not fresh: %x %v", buf[:n], err)
	}
	c.Write(query(8, "example", "com"))
	if n, err = c.Read(buf); err != nil || rcode(t, buf[:n], 8) != 5 {
		t.Fatalf("a name outside: %x %v", buf[:n], err)
	}
}

func TestTCP(t *testing.T) {
	_, _, l := start(t, 1, 300*time.Millisecond)
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for id := uint16(1); id <= 3; id++ {
		if r := exchangeTCP(t, c, query(id, "srv", "writ", "internal")); rcode(t, r, id) != 2 {
			t.Fatalf("query %d: %x", id, r)
		}
	}
	second, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if !closedByServer(t, second) {
		t.Fatal("a client over the limit was served")
	}
	if r := exchangeTCP(t, c, query(4, "srv", "writ", "internal")); rcode(t, r, 4) != 2 {
		t.Fatal("the client within the limit was dropped")
	}
	if !closedByServer(t, c) {
		t.Fatal("an idle client was kept")
	}
	third, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer third.Close()
	if r := exchangeTCP(t, third, query(9, "srv", "writ", "internal")); rcode(t, r, 9) != 2 {
		t.Fatal("the slot was not freed")
	}
	third.Write([]byte{0xff, 0xff})
	if !closedByServer(t, third) {
		t.Fatal("an oversized query kept the connection")
	}
	fourth, _ := net.Dial("tcp", l.Addr().String())
	defer fourth.Close()
	q := query(10, "srv", "writ", "internal")
	q[2] |= 0x80
	fourth.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...))
	if !closedByServer(t, fourth) {
		t.Fatal("a response sent as a query kept the connection")
	}
}

func TestClose(t *testing.T) {
	s, u, l := start(t, 2, time.Hour)
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	exchangeTCP(t, c, query(1, "writ", "internal"))
	done := make(chan struct{})
	go func() {
		s.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("close waited for an open client")
	}
	if !closedByServer(t, c) {
		t.Fatal("a client survived close")
	}
	if _, _, err := u.ReadFromUDP(make([]byte, 1)); err == nil {
		t.Fatal("UDP survived close")
	}
	u2, _ := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	l2, _ := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err := s.Serve(u2, l2); err == nil {
		t.Fatal("served after close")
	}
	if _, err := l2.Accept(); err == nil {
		t.Fatal("a listener given after close stayed open")
	}
}

func TestUDPAllocs(t *testing.T) {
	_, u, _ := start(t, 1, time.Second)
	c, err := net.DialUDP("udp", nil, u.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := query(1, "srv", "writ", "internal")
	buf := make([]byte, 600)
	c.SetDeadline(time.Now().Add(time.Minute))
	c.Write(q)
	c.Read(buf)
	if n := testing.AllocsPerRun(200, func() {
		c.Write(q)
		c.Read(buf)
	}); n > 0 {
		t.Fatalf("%v allocations per exchange", n)
	}
}
