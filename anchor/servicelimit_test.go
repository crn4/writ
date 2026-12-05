package anchor

import (
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/sig"
)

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
	srv := serve(tls.NewListener(limit.Listen(raw, 4, 1), anchortls.Server(n.cert.Load)),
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
	srv := serve(tls.NewListener(limit.Listen(raw, 1, 1), anchortls.Server(n.cert.Load)),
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
