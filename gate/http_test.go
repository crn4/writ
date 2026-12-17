package gate

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
)

type idleCloser struct {
	ln       net.Listener
	drop     func(conn, req int) bool
	reset    bool
	status   int
	mu       sync.Mutex
	conns    int
	requests int
	headers  int
	wg       sync.WaitGroup
}

func newIdleCloser(t *testing.T, drop func(conn, req int) bool) *idleCloser {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &idleCloser{ln: ln, drop: drop, status: http.StatusOK}
	t.Cleanup(func() {
		ln.Close()
		s.wg.Wait()
	})
	s.wg.Go(s.accept)
	return s
}

func (s *idleCloser) accept() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns++
		n := s.conns
		s.mu.Unlock()
		s.wg.Go(func() { s.serve(c, n) })
	}
}

func (s *idleCloser) serve(c net.Conn, conn int) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	for req := 1; ; req++ {
		r, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		io.Copy(io.Discard, r.Body)
		s.mu.Lock()
		s.requests++
		s.headers += len(r.Header.Values("Idempotency-Key"))
		s.mu.Unlock()
		if s.drop(conn, req) {
			if s.reset {
				c.(*net.TCPConn).SetLinger(0)
			}
			return
		}
		res := http.Response{StatusCode: s.status, ProtoMajor: 1, ProtoMinor: 1, ContentLength: 2, Body: io.NopCloser(io.LimitReader(zeros{}, 2))}
		if res.Write(c) != nil {
			return
		}
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func (s *idleCloser) counts() (int, int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns, s.requests, s.headers
}

func TestFreshAskAgainOnAConnectionClosedWhileIdle(t *testing.T) {
	second := func(conn, req int) bool { return conn == 1 && req == 2 }
	always := func(int, int) bool { return true }
	for _, c := range []struct {
		name     string
		drop     func(conn, req int) bool
		reset    bool
		status   int
		asks     int
		ok       bool
		conns    int
		requests int
	}{
		{"closed as the kept connection is reused", second, false, http.StatusOK, 2, true, 2, 3},
		{"reset as the kept connection is reused", second, true, http.StatusOK, 2, true, 2, 3},
		{"a new connection closed without an answer", always, false, http.StatusOK, 1, false, 1, 1},
		{"a new connection reset without an answer", always, true, http.StatusOK, 1, false, 1, 1},
		{"an answer other than 200", func(int, int) bool { return false }, false, http.StatusServiceUnavailable, 1, false, 1, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := newIdleCloser(t, c.drop)
			s.reset, s.status = c.reset, c.status
			client := anchortls.NewClient(nil, anchortls.Options{Timeout: 5 * time.Second, IdleConns: 1, IdleTimeout: time.Minute})
			defer client.CloseIdleConnections()
			h := NewHTTP("http://"+s.ln.Addr().String(), client)
			var err error
			for range c.asks {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_, err = h.Ask(ctx, []byte{1, 2, 3})
				cancel()
			}
			conns, requests, headers := s.counts()
			var status HTTPStatus
			if (err == nil) != c.ok || headers != 0 || conns != c.conns || requests != c.requests || c.status != http.StatusOK && !errors.As(err, &status) {
				t.Fatalf("last ask: %v; %d connections, %d requests, want %d and %d; %d idempotency keys sent", err, conns, requests, c.conns, c.requests, headers)
			}
		})
	}
}
