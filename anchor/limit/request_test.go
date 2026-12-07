package limit

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const maxBody = 32

type deadlines struct{ *httptest.ResponseRecorder }

func (deadlines) SetReadDeadline(time.Time) error { return nil }

func TestHeavyRequestsLimited(t *testing.T) {
	l := New(5, 2)
	hold, entered := make(chan struct{}), make(chan struct{}, 8)
	h := l.Wrap(maxBody, func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-hold
	})
	ask := func(src string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/blocks", nil)
		r.RemoteAddr = src
		rec := httptest.NewRecorder()
		h(deadlines{rec}, r)
		return rec
	}
	var wg sync.WaitGroup
	defer wg.Wait()
	released := false
	release := func() {
		if !released {
			released = true
			close(hold)
		}
	}
	defer release()
	expect := func(src string, admitted bool, why string) {
		t.Helper()
		done := make(chan int, 1)
		wg.Go(func() { done <- ask(src).Code })
		select {
		case code := <-done:
			if admitted || code != http.StatusTooManyRequests {
				t.Fatalf("%s: %d", why, code)
			}
		case <-entered:
			if !admitted {
				t.Fatalf("%s: let through", why)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: no answer", why)
		}
	}
	expect("192.0.2.1:1000", true, "the first from a source")
	expect("192.0.2.1:1001", true, "the second from a source")
	expect("192.0.2.1:1002", false, "a third from one source")
	expect("[2001:db8::1]:1000", true, "an IPv6 address")
	expect("[2001:db8::2]:1000", true, "a second address of that /64")
	expect("[2001:db8::3]:1000", false, "a third address of the same /64")
	expect("[2001:db8:0:1::1]:1000", true, "another /64")
	expect("198.51.100.7:1000", false, "over the total")
	release()
	wg.Wait()
	if rec := ask("192.0.2.1:1003"); rec.Code != http.StatusOK || l.open != 0 || len(l.bySource) != 0 {
		t.Fatalf("after release: %d open %d sources %v", rec.Code, l.open, l.bySource)
	}
}

func TestSlowBodyHoldsNoSlot(t *testing.T) {
	l := NewRequests(2, 2, 300*time.Millisecond)
	served := make(chan []byte, 4)
	srv := httptest.NewServer(l.Wrap(maxBody, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		served <- b
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	var slow []net.Conn
	for range 4 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "POST /blocks HTTP/1.1\r\nHost: x\r\nContent-Length: 16\r\n\r\nab")
		slow = append(slow, c)
	}
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	res, err := http.Post(srv.URL, "application/cbor", strings.NewReader("honest"))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(<-served) != "honest" {
		t.Fatalf("an honest request behind slow bodies: %d after %v", res.StatusCode, time.Since(start))
	}
	for _, c := range slow {
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		rest, err := io.ReadAll(c)
		if err != nil || !strings.HasPrefix(string(rest), "HTTP/1.1 400") {
			t.Fatalf("a slow body: %q %v", rest, err)
		}
	}
	if l.open != 0 || len(served) != 0 {
		t.Fatalf("slots %d, served %d", l.open, len(served))
	}
	big := strings.Repeat("x", maxBody+1)
	res, err = http.Post(srv.URL, "application/cbor", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Fatalf("a body over the bound: %d", res.StatusCode)
	}
}

func TestBodyDeadlineEnds(t *testing.T) {
	l := NewRequests(4, 4, time.Second)
	got := make(chan error, 4)
	srv := httptest.NewServer(l.Wrap(maxBody, func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second)
		got <- r.Context().Err()
	}))
	defer srv.Close()
	res, err := http.Get(srv.URL + "/status")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if err := <-got; err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("a request without a body outlived the body's deadline: %d %v", res.StatusCode, err)
	}
	c, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST /blocks HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\n")
	time.Sleep(50 * time.Millisecond)
	fmt.Fprintf(c, "ab")
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil || !strings.Contains(line, "200") || <-got != nil {
		t.Fatalf("a body a little after the headers: %q %v", line, err)
	}
}

func TestNewRequestsKeepsItsLimits(t *testing.T) {
	l := NewRequests(11, 3, 1234*time.Millisecond)
	if l.total != 11 || l.perSource != 3 || l.bodyWait != 1234*time.Millisecond {
		t.Fatalf("%d/%d %v", l.total, l.perSource, l.bodyWait)
	}
}
