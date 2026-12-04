package anchortls

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/op"
)

func TestClientRefusesRedirects(t *testing.T) {
	var plain atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plain.Store(true) }))
	defer target.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	tc := &tls.Config{InsecureSkipVerify: true}
	base := NewClient(tc, Options{Timeout: 5 * time.Second})
	for name, c := range map[string]*http.Client{"NewClient": base, "WithTimeout": WithTimeout(base, 5*time.Second)} {
		res, err := c.Get(srv.URL + "/blocks")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusTemporaryRedirect {
			t.Fatalf("%s: %d", name, res.StatusCode)
		}
		if _, code, err := Post(context.Background(), c, srv.URL+"/fresh", "application/cbor", []byte{1}, 64); err != nil || code != http.StatusTemporaryRedirect {
			t.Fatalf("%s: post %d %v", name, code, err)
		}
	}
	if plain.Load() {
		t.Fatal("a redirect reached a plain HTTP server")
	}
}

func TestClientBounds(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/header" {
			w.Header().Set("X-Big", strings.Repeat("a", DefaultMaxHeader+1))
		}
		w.Write([]byte(strings.Repeat("b", 100)))
	}))
	defer srv.Close()
	c := NewClient(&tls.Config{InsecureSkipVerify: true}, Options{Timeout: 5 * time.Second})
	if b, code, err := Post(context.Background(), c, srv.URL, "application/cbor", nil, 100); err != nil || code != http.StatusOK || len(b) != 100 {
		t.Fatalf("an answer at the bound: %d %d %v", len(b), code, err)
	}
	if _, _, err := Post(context.Background(), c, srv.URL, "application/cbor", nil, 99); !errors.Is(err, ErrTooLong) {
		t.Fatalf("an answer over the bound: %v", err)
	}
	if _, _, err := Post(context.Background(), c, srv.URL+"/header", "application/cbor", nil, 100); err == nil {
		t.Fatal("a header over the default bound was taken")
	}
}

func TestClientOptions(t *testing.T) {
	dial := func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("no") }
	tc := &tls.Config{}
	c := NewClient(tc, Options{Dial: dial, Timeout: 7 * time.Second, HeaderTimeout: 3 * time.Second, MaxHeader: 2048, IdleConns: 5, MaxConns: 2, IdleTimeout: time.Minute})
	tr := c.Transport.(*http.Transport)
	if tr.TLSClientConfig != tc || tr.DialContext == nil || c.Timeout != 7*time.Second || tr.ResponseHeaderTimeout != 3*time.Second || tr.MaxResponseHeaderBytes != 2048 ||
		tr.MaxIdleConnsPerHost != 5 || tr.MaxConnsPerHost != 2 || tr.IdleConnTimeout != time.Minute || tr.Proxy != nil || c.CheckRedirect == nil {
		t.Fatalf("%+v %+v", c, tr)
	}
	if NewClient(tc, Options{}).Transport.(*http.Transport).MaxResponseHeaderBytes != DefaultMaxHeader {
		t.Fatal("no default header bound")
	}
	w := WithTimeout(c, time.Second)
	if w.Transport != c.Transport || w.Timeout != time.Second || w.CheckRedirect == nil {
		t.Fatalf("WithTimeout: %+v", w)
	}
}

func TestWithBoundLeavesTheConfig(t *testing.T) {
	called := 0
	base := &tls.Config{VerifyConnection: func(tls.ConnectionState) error { called++; return ErrCert }}
	var got []op.KeyID
	b := WithBound(base, func(k op.KeyID) { got = append(got, k) })
	if b == base {
		t.Fatal("the config was changed in place")
	}
	if err := b.VerifyConnection(tls.ConnectionState{}); !errors.Is(err, ErrCert) || called != 1 || len(got) != 0 {
		t.Fatalf("a refused connection: %v %d %v", err, called, got)
	}
	if err := base.VerifyConnection(tls.ConnectionState{}); called != 2 || !errors.Is(err, ErrCert) {
		t.Fatal("the base config changed")
	}
}
