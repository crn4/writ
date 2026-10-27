package anchor

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/probe"
)

func startReflect(t *testing.T, rate int) (*reflector, *atomic.Int64) {
	t.Helper()
	r, err := listenReflect("udp://127.0.0.1:0", rate)
	if err != nil {
		t.Fatal(err)
	}
	var clock atomic.Int64
	clock.Store(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	r.now = func() time.Time { return time.Unix(0, clock.Load()) }
	go r.serve()
	t.Cleanup(r.Close)
	return r, &clock
}

func exchange(t *testing.T, c *net.UDPConn, to netip.AddrPort, req []byte) ([]byte, bool) {
	t.Helper()
	if _, err := c.WriteToUDPAddrPort(req, to); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 256)
	n, _, err := c.ReadFromUDPAddrPort(buf)
	if err != nil {
		return nil, false
	}
	return buf[:n], true
}

func TestReflect(t *testing.T) {
	r, _ := startReflect(t, 100)
	to := r.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	self := c.LocalAddr().(*net.UDPAddr).AddrPort()
	n := probe.Nonce{1, 2, 3}
	req := probe.AppendRequest(nil, &n)
	ans, ok := exchange(t, c, to, req)
	if !ok {
		t.Fatal("no answer")
	}
	if len(ans) > len(req) {
		t.Fatalf("answer %d bytes for a request of %d", len(ans), len(req))
	}
	gn, from, ok := probe.ParseAnswer(ans)
	if !ok || gn != n || from != self {
		t.Fatalf("answer %x %v %v, want %v", gn, from, ok, self)
	}
	for name, b := range map[string][]byte{
		"short":  req[:probe.Size-1],
		"long":   append(append([]byte(nil), req...), 0),
		"answer": probe.AppendAnswer(nil, &n, self),
		"junk":   make([]byte, probe.Size),
	} {
		if _, ok := exchange(t, c, to, b); ok {
			t.Errorf("%s answered", name)
		}
	}
}

func TestReflectRate(t *testing.T) {
	r, clock := startReflect(t, 2)
	to := r.conn.LocalAddr().(*net.UDPAddr).AddrPort()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	n := probe.Nonce{9}
	req := probe.AppendRequest(nil, &n)
	for i := range 2 {
		if _, ok := exchange(t, c, to, req); !ok {
			t.Fatalf("request %d not answered", i)
		}
	}
	if _, ok := exchange(t, c, to, req); ok {
		t.Fatal("answered above the rate")
	}
	clock.Add(int64(time.Second))
	if _, ok := exchange(t, c, to, req); !ok {
		t.Fatal("not answered after the rate refilled")
	}
}

func TestReflectConfig(t *testing.T) {
	c := DefaultNodeConfig(t.TempDir())
	c.ReflectRate = 0
	if c.Validate() == nil {
		t.Fatal("a reflector without a rate validated")
	}
	c.Reflect = ""
	if err := c.Validate(); err != nil {
		t.Fatalf("a disabled reflector refused: %v", err)
	}
}

func TestReflectDualStack(t *testing.T) {
	r, err := listenReflect("udp://:0", 100)
	if err != nil {
		t.Fatal(err)
	}
	go r.serve()
	defer r.Close()
	to := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), r.conn.LocalAddr().(*net.UDPAddr).AddrPort().Port())
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	n := probe.Nonce{5}
	ans, ok := exchange(t, c, to, probe.AppendRequest(nil, &n))
	if !ok {
		t.Fatal("no answer")
	}
	if _, from, ok := probe.ParseAnswer(ans); !ok || from != c.LocalAddr().(*net.UDPAddr).AddrPort() {
		t.Fatalf("answer %v %v", from, ok)
	}
}
