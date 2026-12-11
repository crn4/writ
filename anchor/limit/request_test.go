package limit

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
	l := NewRequests(2, 2, 300*time.Millisecond, time.Minute)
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
	l := NewRequests(4, 4, time.Second, time.Minute)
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
	l := NewRequests(11, 3, 1234*time.Millisecond, 4321*time.Millisecond)
	if l.total != 11 || l.perSource != 3 || l.bodyWait != 1234*time.Millisecond || l.bodyMost != 4321*time.Millisecond || l.bodies.total != 11 || l.bodies.perSource != 3 {
		t.Fatalf("%d/%d %v %v", l.total, l.perSource, l.bodyWait, l.bodyMost)
	}
}

func TestLargeBodiesTakeAPlace(t *testing.T) {
	l := NewRequests(8, 1, time.Second, time.Minute)
	hold, entered := make(chan struct{}), make(chan int, 8)
	h := l.Read(1<<20, func(w http.ResponseWriter, r *http.Request) {
		b, err := Bytes(r, 1<<20)
		if err != nil {
			t.Error(err)
		}
		entered <- len(b)
		<-hold
	})
	ask := func(src string, size int, chunked bool) chan int {
		done := make(chan int, 1)
		go func() {
			var body io.Reader = strings.NewReader(strings.Repeat("x", size))
			if chunked {
				body = io.MultiReader(body)
			}
			r := httptest.NewRequest(http.MethodPost, "/", body)
			r.RemoteAddr = src
			rec := httptest.NewRecorder()
			h(deadlines{rec}, r)
			done <- rec.Code
		}()
		return done
	}
	expect := func(done chan int, admitted bool, why string) {
		t.Helper()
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
	var admitted []chan int
	admit := func(done chan int, why string) {
		t.Helper()
		expect(done, true, why)
		admitted = append(admitted, done)
	}
	admit(ask("192.0.2.1:1", LargeBody+1, false), "a large body")
	expect(ask("192.0.2.1:2", LargeBody+1, false), false, "a second large body from that source")
	expect(ask("192.0.2.1:3", 10, true), false, "a body without a length from that source")
	admit(ask("192.0.2.1:4", LargeBody, false), "a small body from that source")
	admit(ask("192.0.2.2:1", LargeBody+1, true), "a body without a length from another source")
	close(hold)
	for _, done := range admitted {
		<-done
	}
	l.bodies.mu.Lock()
	open := l.bodies.open
	l.bodies.mu.Unlock()
	if open != 0 {
		t.Fatalf("%d body places held after the answers", open)
	}
	small := l.Read(LargeBody, func(w http.ResponseWriter, r *http.Request) {})
	l.bodies = New(0, 0)
	r := httptest.NewRequest(http.MethodPost, "/", io.MultiReader(strings.NewReader("x")))
	rec := httptest.NewRecorder()
	small(deadlines{rec}, r)
	if rec.Code != http.StatusOK {
		t.Fatalf("a route of small bodies took a place: %d", rec.Code)
	}
}

func TestDeclaredLengthOverTheBoundIsRefusedUnread(t *testing.T) {
	l := NewRequests(4, 4, time.Second, time.Minute)
	read := false
	h := l.Read(maxBody, func(w http.ResponseWriter, r *http.Request) { read = true })
	r := httptest.NewRequest(http.MethodPost, "/", readerFunc(func([]byte) (int, error) {
		t.Fatal("the body was read")
		return 0, io.EOF
	}))
	r.ContentLength = maxBody + 1
	rec := httptest.NewRecorder()
	h(deadlines{rec}, r)
	if rec.Code != http.StatusBadRequest || read {
		t.Fatalf("%d, handler ran %v", rec.Code, read)
	}
	for _, size := range []int{maxBody + 1, 10 * maxBody} {
		r = httptest.NewRequest(http.MethodPost, "/", io.MultiReader(strings.NewReader(strings.Repeat("x", size))))
		rec = httptest.NewRecorder()
		h(deadlines{rec}, r)
		if rec.Code != http.StatusBadRequest || read {
			t.Fatalf("a body of %d bytes without a declared length: %d, handler ran %v", size, rec.Code, read)
		}
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

func TestBodyWaitGrowsWithTheBody(t *testing.T) {
	for _, c := range []struct {
		n, max int64
		want   time.Duration
	}{
		{0, 32, 5 * time.Second},
		{-1, 256 << 10, 13 * time.Second},
		{64 << 10, 256 << 10, 7 * time.Second},
		{256 << 10, 256 << 10, 13 * time.Second},
	} {
		if got := bodyWait(5*time.Second, c.n, c.max); got != c.want {
			t.Fatalf("%d of %d: %v, want %v", c.n, c.max, got, c.want)
		}
	}
}

func TestBodyDeadlineWithinTheRequestTimeout(t *testing.T) {
	l := NewRequests(4, 4, 5*time.Second, 30*time.Second)
	if got := l.bodyDeadline(64<<10, 1<<20); got != 7*time.Second {
		t.Fatalf("a short body: %v", got)
	}
	if got := l.bodyDeadline(-1, 1<<20); got != 30*time.Second {
		t.Fatalf("a body of 1 MiB: %v, want the request timeout", got)
	}
}

func TestLargeBodyWaitsForAPlaceBeforeItIsRead(t *testing.T) {
	l := NewRequests(1, 1, time.Second, time.Minute)
	if !l.bodies.Take(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("no place")
	}
	read := false
	h := l.Read(1<<20, func(http.ResponseWriter, *http.Request) {})
	r := httptest.NewRequest(http.MethodPost, "/", readerFunc(func([]byte) (int, error) {
		read = true
		return 0, io.EOF
	}))
	r.RemoteAddr, r.ContentLength = "192.0.2.9:1", LargeBody+1
	rec := httptest.NewRecorder()
	h(deadlines{rec}, r)
	if rec.Code != http.StatusTooManyRequests || read {
		t.Fatalf("%d, read %v", rec.Code, read)
	}
}

func TestLargeBodyPlaceReleasedOnPanic(t *testing.T) {
	l := NewRequests(4, 4, time.Second, time.Minute)
	h := l.Read(1<<20, func(http.ResponseWriter, *http.Request) { panic("handler") })
	func() {
		defer func() { recover() }()
		h(deadlines{httptest.NewRecorder()}, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", LargeBody+1))))
	}()
	if l.bodies.open != 0 {
		t.Fatalf("%d body places held after a panic", l.bodies.open)
	}
}

func TestLargeBodyWithoutPlacesRefused(t *testing.T) {
	h := New(4, 4).Read(1<<20, func(http.ResponseWriter, *http.Request) {})
	rec := httptest.NewRecorder()
	h(deadlines{rec}, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", LargeBody+1))))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("%d", rec.Code)
	}
}

func TestBytesOnlyWithinTheBound(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("abcd"))
	if _, err := Bytes(r, 3); err == nil {
		t.Fatal("an unread body over the bound")
	}
	r = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("abc"))
	if b, err := Bytes(r, 3); err != nil || string(b) != "abc" {
		t.Fatalf("%q %v", b, err)
	}
	if b, err := io.ReadAll(r.Body); err != nil || string(b) != "abc" {
		t.Fatalf("the body after Bytes: %q %v", b, err)
	}
	l := NewRequests(4, 4, time.Second, time.Minute)
	l.Read(8, func(w http.ResponseWriter, r *http.Request) {
		if _, err := Bytes(r, 3); err == nil {
			t.Fatal("a read body over a smaller bound")
		}
	})(deadlines{httptest.NewRecorder()}, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("abcd")))
}
