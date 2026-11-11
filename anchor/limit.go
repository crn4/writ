package anchor

import (
	"net"
	"net/http"
	"net/netip"
	"sync"
)

type sourceLimit struct {
	total     int
	perSource int
	mu        sync.Mutex
	open      int
	bySource  map[netip.Addr]int
}

func newSourceLimit(total, perSource int) *sourceLimit {
	return &sourceLimit{total: total, perSource: perSource, bySource: map[netip.Addr]int{}}
}

type limitListener struct {
	net.Listener
	*sourceLimit
}

func limitListen(l net.Listener, total, perSource int) *limitListener {
	return &limitListener{Listener: l, sourceLimit: newSourceLimit(total, perSource)}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		src := sourceOf(c.RemoteAddr())
		if l.take(src) {
			return &limitConn{Conn: c, l: l, src: src}, nil
		}
		c.Close()
	}
}

func (l *sourceLimit) take(src netip.Addr) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open >= l.total || l.bySource[src] >= l.perSource {
		return false
	}
	l.open++
	l.bySource[src]++
	return true
}

func (l *sourceLimit) release(src netip.Addr) {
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

type limitConn struct {
	net.Conn
	l    *limitListener
	src  netip.Addr
	once sync.Once
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { c.l.release(c.src) })
	return err
}

func (l *sourceLimit) wrap(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		ip, _ := remoteIP(req)
		src := sourceNet(ip)
		if !l.take(src) {
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		defer l.release(src)
		h(w, req)
	}
}
