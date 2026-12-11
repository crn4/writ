package chain

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func server(t *testing.T, routes map[string]string) *Client {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var call map[string]json.RawMessage
			var tx struct {
				Tx []byte `json:"tx"`
			}
			var method string
			if r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&call) != nil ||
				string(call["jsonrpc"]) != `"2.0"` || string(call["id"]) != "1" || json.Unmarshal(call["method"], &method) != nil ||
				json.Unmarshal(call["params"], &tx) != nil || len(call) != 4 {
				http.Error(w, "not a JSON-RPC call", http.StatusBadRequest)
				return
			}
			r.URL.Path, r.URL.RawQuery = "/"+method, "tx=0x"+hex.EncodeToString(tx.Tx)
		}
		body, ok := routes[r.URL.Path+"?"+r.URL.RawQuery]
		if !ok {
			body, ok = routes[r.URL.Path]
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	s.Config.MaxHeaderBytes = 4 << 10
	s.StartTLS()
	t.Cleanup(s.Close)
	c, err := New(s.URL, time.Second, 1<<20, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var hash = strings.Repeat("ab", 32)

func block(height, hash string) string {
	return `{"result":{"block":{"header":{"height":"` + height + `","time":"2027-01-15T08:00:01.5Z","app_hash":"` + hash +
		`"},"data":{"txs":["AQI="]}}}}`
}

func TestNew(t *testing.T) {
	for addr, ok := range map[string]bool{"https://a:1": true, "https://10.0.0.1:26660/": true, "tcp://127.0.0.1:26657": false, "http://a:1": false,
		"https://a": false, "ftp://a": false, "127.0.0.1:26657": false, "https://": false, "https://u@a:1": false, "https://a:1/rpc": false} {
		if _, err := New(addr, time.Second, 1<<20, &tls.Config{}); (err == nil) != ok {
			t.Fatalf("%s: %v", addr, err)
		}
	}
}

func TestBlock(t *testing.T) {
	c := server(t, map[string]string{
		"/block?height=7":  block("7", hash),
		"/block?height=8":  block("9", hash),
		"/block?height=10": block("10", "zz"),
		"/block?height=11": block("11", hash[:10]),
		"/block?height=12": `{"error":{"code":-32603,"message":"height 12 is not available","data":""}}`,
		"/block?height=13": `not json`,
	})
	ctx := context.Background()
	b, err := c.Block(ctx, 7)
	if err != nil || b.Time != 1800000001 || hex.EncodeToString(b.AppHash[:]) != hash || len(b.Txs) != 1 || b.Txs[0][1] != 2 {
		t.Fatalf("block: %+v %v", b, err)
	}
	for _, h := range []int64{8, 10, 11, 12, 13, 14} {
		if _, err := c.Block(ctx, h); err == nil {
			t.Fatalf("block %d accepted", h)
		} else if h != 14 && !errors.Is(err, ErrRPC) {
			t.Fatalf("block %d: %v", h, err)
		}
	}
}

func TestCommit(t *testing.T) {
	c := server(t, map[string]string{
		"/broadcast_tx_commit?tx=0x0102": `{"result":{"check_tx":{"code":0},"tx_result":{"code":0},"height":"5"}}`,
		"/broadcast_tx_commit?tx=0x0103": `{"result":{"check_tx":{"code":1,"log":"fold: wrong counter"},"tx_result":{},"height":"0"}}`,
		"/broadcast_tx_commit?tx=0x0104": `{"result":{"check_tx":{"code":0},"tx_result":{"code":1,"log":"fold: no right"},"height":"6"}}`,
	})
	ctx := context.Background()
	for tx, want := range map[byte]Result{2: {Height: 5, OK: true}, 3: {CheckLog: "fold: wrong counter"}, 4: {Height: 6, Log: "fold: no right"}} {
		got, err := c.Commit(ctx, []byte{1, tx})
		if err != nil || got != want {
			t.Fatalf("tx %d: %+v %v", tx, got, err)
		}
	}
}

func TestLargeTransactionSentInTheBody(t *testing.T) {
	tx := make([]byte, 160<<10)
	for i := range tx {
		tx[i] = byte(i)
	}
	c := server(t, map[string]string{"/broadcast_tx_sync?tx=0x" + hex.EncodeToString(tx): `{"result":{"code":0}}`})
	if err := c.Send(context.Background(), tx); err != nil {
		t.Fatal(err)
	}
}

func TestAppState(t *testing.T) {
	id, st, err := AppState([]byte(`{"chain_id":"writ","app_state":{"chain_id":"writ"}}`))
	if err != nil || id != "writ" || string(st) != `{"chain_id":"writ"}` {
		t.Fatalf("%s %s %v", id, st, err)
	}
	for _, b := range []string{`{"chain_id":"writ"}`, `{"app_state":{}}`, `nope`} {
		if _, _, err := AppState([]byte(b)); err == nil {
			t.Fatalf("%s accepted", b)
		}
	}
}

func TestRules(t *testing.T) {
	info := func(version string) string {
		return `{"result":{"response":{"version":"` + version + `","app_version":"0"}}}`
	}
	for _, c := range []struct {
		name string
		body string
		want uint64
		ok   bool
	}{
		{"names its rules", info("writ-anchor/1 rules 3"), 3, true},
		{"a release before rules versions", info("writ-anchor/1"), 0, true},
		{"garbled rules", info("writ-anchor/1 rules x"), 0, false},
		{"an error", `{"error":{"code":-32601,"message":"Method not found"}}`, 0, false},
	} {
		got, err := server(t, map[string]string{"/abci_info": c.body}).Rules(context.Background())
		if (err == nil) != c.ok || got != c.want || !c.ok && !errors.Is(err, ErrRPC) {
			t.Fatalf("%s: %d %v", c.name, got, err)
		}
	}
}

func TestRedirectsAndRefusalsShown(t *testing.T) {
	var plain atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plain.Store(true) }))
	defer target.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			http.Error(w, "busy", http.StatusTooManyRequests)
			return
		}
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, err := New(srv.URL, 5*time.Second, 1<<20, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	var out json.RawMessage
	if err := c.call(context.Background(), "block", nil, &out); !errors.Is(err, ErrRPC) || !strings.Contains(err.Error(), "307") || plain.Load() {
		t.Fatalf("a redirect: %v, plain server reached %v", err, plain.Load())
	}
	if err := c.call(context.Background(), "status", nil, &out); !errors.Is(err, ErrRPC) || !strings.Contains(err.Error(), "429") {
		t.Fatalf("a refusal: %v", err)
	}
}
