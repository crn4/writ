package anchor

import (
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/sig"
)

var errQueueEmpty = errors.New("queue empty")

type queueListener struct {
	queue []net.Conn
}

func (q *queueListener) Accept() (net.Conn, error) {
	if len(q.queue) == 0 {
		return nil, errQueueEmpty
	}
	c := q.queue[0]
	q.queue = q.queue[1:]
	return c, nil
}
func (q *queueListener) Close() error   { return nil }
func (q *queueListener) Addr() net.Addr { return &net.TCPAddr{} }

type fakeConn struct {
	net.Conn
	remote net.Addr
	closed int
}

func (c *fakeConn) RemoteAddr() net.Addr { return c.remote }
func (c *fakeConn) Close() error         { c.closed++; return nil }

func tcpFrom(s string) net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s))
}

type limitStep struct {
	from  []string
	close int
	want  int
}

func dial(from ...string) limitStep   { return limitStep{from: from, want: len(from) - 1} }
func refuse(from ...string) limitStep { return limitStep{from: from, want: -1} }
func hangUp(i int) limitStep          { return limitStep{close: i} }

func TestLimitListener(t *testing.T) {
	a, b, c := "10.0.0.1:1000", "10.0.0.2:1000", "10.0.0.3:1000"
	for _, tc := range []struct {
		name             string
		total, perSource int
		steps            []limitStep
	}{
		{"per source", 64, 8, []limitStep{dial(a), dial(a), dial(a), dial(a), dial(a), dial(a), dial(a), dial(a), refuse(a), dial(b), refuse("10.0.0.1:2000")}},
		{"total", 3, 2, []limitStep{dial(a), dial(a), dial(b), refuse(c), refuse(b), hangUp(0), dial(c), refuse(c)}},
		{"release on close", 4, 1, []limitStep{dial(a), refuse(a), hangUp(0), dial(a), refuse(a)}},
		{"double close releases once", 2, 1, []limitStep{dial(a), hangUp(0), hangUp(0), dial(b), dial(c), refuse("10.0.0.4:1")}},
		{"a refused connection does not stop Accept", 4, 1, []limitStep{dial(a), dial(a, a, b), dial(a, c)}},
		{"mapped and plain IPv4 are one source", 4, 1, []limitStep{dial("[::ffff:10.0.0.1]:1"), refuse("10.0.0.1:2"), dial("[2001:db8::1]:1"), refuse("[2001:db8::1]:2"), refuse("[2001:db8::2]:1"), dial("[2001:db8:0:1::2]:1")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &queueListener{}
			l := limitListen(q, tc.total, tc.perSource)
			var accepted []net.Conn
			for i, s := range tc.steps {
				if s.from == nil {
					if err := accepted[s.close].Close(); err != nil {
						t.Fatal(err)
					}
					continue
				}
				var sent []*fakeConn
				for _, f := range s.from {
					fc := &fakeConn{remote: tcpFrom(f)}
					sent = append(sent, fc)
					q.queue = append(q.queue, fc)
				}
				got, err := l.Accept()
				switch {
				case s.want < 0 && !errors.Is(err, errQueueEmpty):
					t.Fatalf("step %d: accepted %v", i, s.from)
				case s.want >= 0 && (err != nil || got.(*limitConn).Conn != sent[s.want]):
					t.Fatalf("step %d: want connection %d of %v: %v", i, s.want, s.from, err)
				}
				for j, fc := range sent {
					if wantClosed := j != s.want; (fc.closed == 1) != wantClosed {
						t.Fatalf("step %d: connection %d from %s closed %d times", i, j, s.from[j], fc.closed)
					}
				}
				if s.want >= 0 {
					accepted = append(accepted, got)
				}
				if len(q.queue) != 0 {
					t.Fatalf("step %d: %d connections left in the queue", i, len(q.queue))
				}
			}
		})
	}
}

func TestLimitListenerReleasesEverything(t *testing.T) {
	q := &queueListener{}
	l := limitListen(q, 16, 4)
	var conns []net.Conn
	for i := range 16 {
		q.queue = append(q.queue, &fakeConn{remote: tcpFrom(netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i % 4)}), 1).String())})
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Go(func() { c.Close(); c.Close() })
	}
	wg.Wait()
	if l.open != 0 || len(l.bySource) != 0 {
		t.Fatalf("after closing everything: %d open, %d sources", l.open, len(l.bySource))
	}
}

func TestSourceOf(t *testing.T) {
	for _, c := range []struct {
		name string
		addr net.Addr
		want netip.Addr
	}{
		{"IPv4", tcpFrom("192.0.2.1:5"), netip.MustParseAddr("192.0.2.1")},
		{"mapped IPv6", tcpFrom("[::ffff:192.0.2.1]:5"), netip.MustParseAddr("192.0.2.1")},
		{"IPv6 with a zone", tcpFrom("[fe80::1%en0]:5"), netip.MustParseAddr("fe80::")},
		{"IPv6 by its /64", tcpFrom("[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:5"), netip.MustParseAddr("2001:db8:1:2::")},
		{"not TCP", &net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 5}, netip.MustParseAddr("192.0.2.1")},
		{"unparsable", &net.UnixAddr{Name: "/tmp/s", Net: "unix"}, netip.Addr{}},
		{"none", nil, netip.Addr{}},
	} {
		if got := sourceOf(c.addr); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLimitedServiceRefusesOverTheLimit(t *testing.T) {
	key, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newResponder("writ-test", key)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{resp: resp, cfg: NodeConfig{TLSLifetimeHours: 10, TLSRenewHours: 2}}
	if err := n.renew(time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, err := listen("tcp://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var served atomic.Int64
	srv := serve(tls.NewListener(limitListen(raw, 4, 1), anchortls.Server(n.cert.Load)),
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { served.Add(1); io.WriteString(w, "ok") }), 5*time.Second, 5*time.Second)
	defer srv.Close()
	addr := raw.Addr().String()
	held, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	refused, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	refused.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := refused.Read(make([]byte, 1)); err == nil || errors.Is(err, net.ErrClosed) || isTimeout(err) {
		t.Fatalf("a second connection from the same source: %v", err)
	}
	refused.Close()
	held.Close()
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}
	deadline := time.Now().Add(5 * time.Second)
	for served.Load() == 0 && time.Now().Before(deadline) {
		if r, err := client.Get("https://" + addr + "/"); err == nil {
			r.Body.Close()
		}
	}
	if served.Load() == 0 {
		t.Fatal("the service stopped accepting after refusing a connection")
	}
}

func TestSilentConnectionsLeaveAtTheHeaderTimeout(t *testing.T) {
	key, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newResponder("writ-test", key)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{resp: resp, cfg: NodeConfig{TLSLifetimeHours: 10, TLSRenewHours: 2}}
	if err := n.renew(time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, err := listen("tcp://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := serve(tls.NewListener(limitListen(raw, 1, 1), anchortls.Server(n.cert.Load)),
		http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }), 10*time.Second, 300*time.Millisecond)
	defer srv.Close()
	silent, err := net.Dial("tcp", raw.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	begin := time.Now()
	silent.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := silent.Read(make([]byte, 1)); err == nil || isTimeout(err) {
		t.Fatalf("a silent connection was kept: %v", err)
	}
	if took := time.Since(begin); took > 3*time.Second {
		t.Fatalf("a silent connection held its slot for %v", took)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}}
	deadline := time.Now().Add(5 * time.Second)
	for {
		r, err := client.Get("https://" + raw.Addr().String() + "/")
		if err == nil {
			r.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the slot of the silent connection was not freed: %v", err)
		}
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}
