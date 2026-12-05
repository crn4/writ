package limit

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

type Sources struct {
	total     int
	perSource int
	bodyWait  time.Duration
	mu        sync.Mutex
	open      int
	bySource  map[netip.Addr]int
}

func New(total, perSource int) *Sources {
	return &Sources{total: total, perSource: perSource, bySource: map[netip.Addr]int{}}
}

func NewRequests(total, perSource int, bodyWait time.Duration) *Sources {
	l := New(total, perSource)
	l.bodyWait = bodyWait
	return l
}

func (l *Sources) Limits() (total, perSource int, bodyWait time.Duration) {
	return l.total, l.perSource, l.bodyWait
}

type Listener struct {
	net.Listener
	*Sources
}

func Listen(l net.Listener, total, perSource int) *Listener {
	return &Listener{Listener: l, Sources: New(total, perSource)}
}

func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		src := sourceOf(c.RemoteAddr())
		if l.Take(src) {
			return &conn{Conn: c, l: l, src: src}, nil
		}
		c.Close()
	}
}

func (l *Sources) Take(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open >= l.total || l.bySource[src] >= l.perSource {
		return false
	}
	l.open++
	l.bySource[src]++
	return true
}

func (l *Sources) Release(src netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	if n := l.bySource[src] - 1; n > 0 {
		l.bySource[src] = n
	} else {
		delete(l.bySource, src)
	}
}

func sourceOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		return sourceNet(t.AddrPort().Addr())
	}
	if a == nil {
		return netip.Addr{}
	}
	p, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return sourceNet(p.Addr())
}

func sourceNet(a netip.Addr) netip.Addr {
	a = a.Unmap()
	if !a.Is6() {
		return a
	}
	p, _ := a.Prefix(64)
	return p.Addr()
}

type conn struct {
	net.Conn
	l    *Listener
	src  netip.Addr
	once sync.Once
}

func (c *conn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.Release(c.src) })
	return err
}

func (l *Sources) Wrap(maxBody int64, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		body, ok := readBody(w, req, maxBody, l.bodyWait)
		if !ok {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		req.Body, req.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
		ip, _ := RemoteIP(req)
		src := sourceNet(ip)
		if !l.Take(src) {
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		defer l.Release(src)
		h(w, req)
	}
}

func RemoteIP(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	return ip, err == nil
}

func readBody(w http.ResponseWriter, req *http.Request, maxBody int64, wait time.Duration) ([]byte, bool) {
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(time.Now().Add(wait)) != nil {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err != nil || int64(len(body)) > maxBody {
		return nil, false
	}
	return body, rc.SetReadDeadline(time.Time{}) == nil
}
