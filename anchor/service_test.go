package anchor

import (
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/sig"
)

func TestServiceCertificateRenewal(t *testing.T) {
	key, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := newResponder("writ-test", key)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{resp: resp, cfg: NodeConfig{TLSLifetimeHours: 10, TLSRenewHours: 2}}
	start := time.Unix(1_800_000_000, 0)
	if err := n.renew(start); err != nil {
		t.Fatal(err)
	}
	first := n.cert.Load()
	set := []fresh.Anchor{{ID: resp.id, Key: key.Public()}}
	if err := anchortls.Verify(first.Leaf, []byte("writ-test"), set, start); err != nil {
		t.Fatalf("the service certificate: %v", err)
	}
	if err := anchortls.Verify(first.Leaf, []byte("writ-test"), set, start.Add(10*time.Hour)); err == nil {
		t.Fatal("the certificate outlives its lifetime")
	}
	if err := n.renew(start.Add(8*time.Hour - time.Second)); err != nil || n.cert.Load() != first {
		t.Fatalf("renewed before the window: %v", err)
	}
	if err := n.renew(start.Add(8 * time.Hour)); err != nil || n.cert.Load() == first {
		t.Fatalf("not renewed inside the window: %v", err)
	}
	if err := anchortls.Verify(n.cert.Load().Leaf, []byte("writ-test"), set, start.Add(17*time.Hour)); err != nil {
		t.Fatalf("the renewed certificate: %v", err)
	}
}

func TestServiceConfig(t *testing.T) {
	for _, c := range []struct {
		name          string
		life, renew   int64
		timeout, want bool
	}{
		{"defaults", 720, 168, true, true},
		{"renewal as long as the lifetime", 24, 24, true, false},
		{"no renewal window", 24, 0, true, false},
		{"a lifetime of a year", 8760, 168, true, true},
		{"a lifetime above a year", 8761, 168, true, false},
		{"no timeout", 720, 168, false, false},
	} {
		cfg := DefaultNodeConfig(t.TempDir())
		cfg.TLSLifetimeHours, cfg.TLSRenewHours = c.life, c.renew
		if !c.timeout {
			cfg.ServiceTimeoutMS = 0
		}
		if err := cfg.Validate(); (err == nil) != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestServiceConnsConfig(t *testing.T) {
	for _, c := range []struct {
		name             string
		total, perSource int
		why              string
	}{
		{"defaults", 4096, 64, ""},
		{"two connections from each of 64 sources", 128, 2, ""},
		{"a 64th of the total from one source", 1024, 16, ""},
		{"fewer than 64 sources take every connection", 4095, 64, "service_max_conns 4095"},
		{"per source as large as the total", 4096, 4096, "service_max_conns 4096"},
		{"one connection needs fewer than 64 sources", 1, 1, "service_max_conns 1 "},
		{"per source above the total", 8, 9, "service_max_conns 8 "},
		{"no connections", 0, 0, "service_max_conns_per_source 0 "},
		{"no connections per source", 4096, 0, "service_max_conns_per_source 0 "},
		{"negative total", -1, 1, "service_max_conns -1 "},
		{"negative per source", 4096, -1, "service_max_conns_per_source -1 "},
	} {
		cfg := DefaultNodeConfig(t.TempDir())
		if c.name == "defaults" && (cfg.ServiceMaxConns != c.total || cfg.ServiceSourceConns != c.perSource) {
			t.Fatalf("defaults %d %d", cfg.ServiceMaxConns, cfg.ServiceSourceConns)
		}
		cfg.ServiceMaxConns, cfg.ServiceSourceConns = c.total, c.perSource
		cfg.Mailbox.MaxWaits, cfg.Blocks.MaxRequests, cfg.Blocks.SourceRequests, cfg.RPCMaxRequests, cfg.RPCSourceRequests, cfg.RPCBurstRequests, cfg.RPCSharedRequests = 1, 1, 1, 64, 1, 1, 0
		err := cfg.Validate()
		if c.why == "" && err != nil || c.why != "" && (!errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), c.why)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestServiceHeaderTimeoutConfig(t *testing.T) {
	for _, c := range []struct {
		name            string
		header, timeout int64
		want            bool
	}{
		{"defaults", 5000, 30000, true},
		{"as long as the request", 30000, 30000, true},
		{"longer than the request", 30001, 30000, false},
		{"none", 0, 30000, false},
	} {
		cfg := DefaultNodeConfig(t.TempDir())
		if c.name == "defaults" && (cfg.ServiceHeaderMS != c.header || cfg.ServiceTimeoutMS != c.timeout) {
			t.Fatalf("defaults %d %d", cfg.ServiceHeaderMS, cfg.ServiceTimeoutMS)
		}
		cfg.ServiceHeaderMS, cfg.ServiceTimeoutMS = c.header, c.timeout
		if err := cfg.Validate(); (err == nil) != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestRPCProxyAllowsOnlyListedMethods(t *testing.T) {
	var got []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+string(b))
		w.Write([]byte("ok"))
	}))
	defer backend.Close()
	h, err := rpcProxy("tcp://"+strings.TrimPrefix(backend.URL, "http://"), []string{"status", "block"}, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, method, path, body string
		upgrade                  bool
		want                     int
	}{
		{"a listed method by path", http.MethodGet, "/status", "", false, http.StatusOK},
		{"an unlisted method by path", http.MethodGet, "/net_info", "", false, http.StatusNotFound},
		{"the route list", http.MethodGet, "/", "", false, http.StatusNotFound},
		{"a listed JSON-RPC call", http.MethodPost, "/", `{"jsonrpc":"2.0","id":1,"method":"block","params":{}}`, false, http.StatusOK},
		{"an unlisted JSON-RPC call", http.MethodPost, "/", `{"jsonrpc":"2.0","id":1,"method":"net_info"}`, false, http.StatusNotFound},
		{"a JSON-RPC batch", http.MethodPost, "/", `[{"method":"status"},{"method":"net_info"}]`, false, http.StatusNotFound},
		{"a call over the body limit", http.MethodPost, "/", `{"method":"status"}` + strings.Repeat(" ", 64), false, http.StatusNotFound},
		{"a method key in another case", http.MethodPost, "/", `{"method":"status","Method":"net_info"}`, false, http.StatusNotFound},
		{"a repeated method key", http.MethodPost, "/", `{"method":"status","method":"net_info"}`, false, http.StatusNotFound},
		{"a repeated method key, the listed one last", http.MethodPost, "/", `{"method":"net_info","method":"status"}`, false, http.StatusOK},
		{"a method that is not a string", http.MethodPost, "/", `{"method":["status"]}`, false, http.StatusNotFound},
		{"a POST to a path", http.MethodPost, "/status", `{"method":"status"}`, false, http.StatusNotFound},
		{"a WebSocket upgrade", http.MethodGet, "/status", "", true, http.StatusNotFound},
	} {
		got = nil
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		if c.upgrade {
			r.Header.Set("Upgrade", "websocket")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.want)
		}
		if forwarded := len(got) > 0; forwarded != (c.want == http.StatusOK) {
			t.Errorf("%s: forwarded %v", c.name, got)
		}
		if c.want == http.StatusOK && c.body != "" && !strings.HasSuffix(got[0], c.body) {
			t.Errorf("%s: the body changed on the way: %q", c.name, got[0])
		}
	}
}
