package mailbox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/invite"
)

func client(t *testing.T, timeout time.Duration, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	return WithTLS(srv.URL, timeout, srv.Client().Transport.(*http.Transport).TLSClientConfig)
}

func TestGetWaitsThroughBusyAndTimeouts(t *testing.T) {
	var n atomic.Int32
	c := client(t, 300*time.Millisecond, func(w http.ResponseWriter, _ *http.Request) {
		switch n.Add(1) {
		case 1:
			w.WriteHeader(http.StatusTooManyRequests)
		case 2:
			time.Sleep(time.Second)
		case 3:
			w.WriteHeader(http.StatusNoContent)
		default:
			w.Write([]byte("A"))
		}
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	v, err := c.Get(ctx, &invite.Slot{})
	if err != nil || string(v) != "A" {
		t.Fatalf("got %q %v after %d requests", v, err, n.Load())
	}
}

func TestGetStopsOnGone(t *testing.T) {
	c := client(t, time.Second, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusGone) })
	if _, err := c.Get(context.Background(), &invite.Slot{}); err != ErrGone {
		t.Fatal(err)
	}
}

func TestGetStopsWithTheContext(t *testing.T) {
	c := client(t, time.Second, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Get(ctx, &invite.Slot{}); err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
}

func TestNoRedirects(t *testing.T) {
	var followed atomic.Bool
	c := client(t, time.Second, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed.Store(true)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	})
	err := c.Put(context.Background(), &invite.Put{Payload: []byte("x")})
	if err == nil || followed.Load() {
		t.Fatalf("a redirect was followed: %v", err)
	}
}

func TestErrorTextIsPrintable(t *testing.T) {
	c := client(t, time.Second, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("bad\x1b]52;c;AA==\x07" + strings.Repeat("x", 400)))
	})
	err := c.Put(context.Background(), &invite.Put{Payload: []byte("x")})
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\x07") || len(err.Error()) > 300 {
		t.Fatalf("%q", err)
	}
}
