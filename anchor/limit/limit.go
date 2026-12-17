package limit

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	LargeBody = 16 << 10
	bodyRate  = 32 << 10
)

var ErrUnread = errors.New("limit: the body was not read within its bound")

type Sources struct {
	total     int
	perSource int
	burst     int
	shared    int
	bodyWait  time.Duration
	bodyMost  time.Duration
	bodies    *Sources
	mu        sync.Mutex
	open      int
	extra     int
	bySource  map[netip.Addr]int
}

func New(total, perSource int) *Sources {
	return &Sources{total: total, perSource: perSource, burst: perSource, bySource: map[netip.Addr]int{}}
}

func NewRequests(total, perSource int, bodyWait, bodyMost time.Duration) *Sources {
	return NewCalls(total, perSource, perSource, 0, bodyWait, bodyMost)
}

func NewCalls(total, perSource, burst, shared int, bodyWait, bodyMost time.Duration) *Sources {
	l := New(total, perSource)
	l.burst, l.shared = burst, shared
	l.bodyWait, l.bodyMost, l.bodies = bodyWait, bodyMost, New(total, perSource)
	return l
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
	n := l.bySource[src]
	if l.open >= l.total+l.shared || n >= l.burst {
		return false
	}
	if n >= l.perSource {
		if l.extra >= l.shared {
			return false
		}
		l.extra++
	}
	l.open++
	l.bySource[src] = n + 1
	return true
}

func (l *Sources) Release(src netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	n := l.bySource[src]
	if n > l.perSource {
		l.extra--
	}
	if n > 1 {
		l.bySource[src] = n - 1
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
	return l.Read(maxBody, func(w http.ResponseWriter, req *http.Request) {
		src := Source(req)
		if !l.Take(src) {
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		defer l.Release(src)
		h(w, req)
	})
}

func (l *Sources) Read(maxBody int64, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		n := req.ContentLength
		if n > maxBody {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if maxBody > LargeBody && (n < 0 || n > LargeBody) {
			src := Source(req)
			if l.bodies == nil || !l.bodies.Take(src) {
				http.Error(w, "busy", http.StatusTooManyRequests)
				return
			}
			defer l.bodies.Release(src)
		}
		b, ok := readBody(w, req, n, maxBody, l.bodyDeadline(n, maxBody))
		if !ok {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		req.Body, req.ContentLength = &body{Reader: bytes.NewReader(b), b: b}, int64(len(b))
		h(w, req)
	}
}

func (l *Sources) bodyDeadline(n, maxBody int64) time.Duration {
	return min(bodyWait(l.bodyWait, n, maxBody), l.bodyMost)
}

func bodyWait(base time.Duration, n, maxBody int64) time.Duration {
	if n < 0 {
		n = maxBody
	}
	return base + time.Duration(n)*time.Second/bodyRate
}

type body struct {
	*bytes.Reader
	b []byte
}

func (*body) Close() error { return nil }

func Bytes(req *http.Request, maxBody int64) ([]byte, error) {
	if b, ok := req.Body.(*body); ok {
		if int64(len(b.b)) > maxBody {
			return nil, ErrUnread
		}
		return b.b, nil
	}
	b, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err != nil || int64(len(b)) > maxBody {
		return nil, ErrUnread
	}
	req.Body, req.ContentLength = &body{Reader: bytes.NewReader(b), b: b}, int64(len(b))
	return b, nil
}

func Source(r *http.Request) netip.Addr {
	ip, _ := RemoteIP(r)
	return sourceNet(ip)
}

func RemoteIP(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	return ip, err == nil
}

func readBody(w http.ResponseWriter, req *http.Request, n, maxBody int64, wait time.Duration) ([]byte, bool) {
	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(time.Now().Add(wait)) != nil {
		return nil, false
	}
	var b []byte
	var err error
	if n >= 0 {
		b = make([]byte, n)
		_, err = io.ReadFull(req.Body, b)
	} else {
		b, err = io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	}
	if err != nil || int64(len(b)) > maxBody {
		return nil, false
	}
	return b, rc.SetReadDeadline(time.Time{}) == nil
}
