package anchor

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/invite"
	"github.com/crn4/writ/snapshot"
)

func snapQuery(below, height, off uint64) []byte {
	q := codec.AppendArray(nil, 3)
	return codec.AppendUint(codec.AppendUint(codec.AppendUint(q, below), height), off)
}

type piece struct {
	status int
	height uint64
	size   uint64
	data   []byte
}

func askSnapshot(t testing.TB, s *snapServer, q []byte) piece {
	t.Helper()
	rec := httptest.NewRecorder()
	s.serve(rec, httptest.NewRequest(http.MethodPost, "/snapshot", bytes.NewReader(q)))
	if rec.Code != http.StatusOK {
		return piece{status: rec.Code}
	}
	body := rec.Body.Bytes()
	if n, err := strconv.Atoi(rec.Header().Get("Content-Length")); err != nil || n != len(body) {
		t.Fatalf("content length %q, body %d", rec.Header().Get("Content-Length"), len(body))
	}
	d := codec.NewDecoder(body)
	p := piece{status: rec.Code}
	var err error
	if err = d.ArrayOf(3); err == nil {
		if p.height, err = d.Uint(); err == nil {
			if p.size, err = d.Uint(); err == nil {
				if p.data, err = d.Bytes(); err == nil {
					err = d.Done()
				}
			}
		}
	}
	if err != nil {
		t.Fatalf("answer: %v", err)
	}
	return p
}

func testSizer(full int) sizer {
	return sizer{heavy: limit.New(16, 4), light: min(4<<10, full), full: full}
}

func download(t testing.TB, s *snapServer, below uint64) (uint64, []byte, int) {
	t.Helper()
	first := askSnapshot(t, s, snapQuery(below, 0, 0))
	if first.status != http.StatusOK {
		return 0, nil, first.status
	}
	if len(first.data) > s.sizer.full || len(first.data) < min(s.sizer.full, int(first.size)) {
		t.Fatalf("first piece: %d bytes of %d", len(first.data), first.size)
	}
	out := first.data
	for uint64(len(out)) < first.size {
		p := askSnapshot(t, s, snapQuery(below, first.height, uint64(len(out))))
		if p.status != http.StatusOK {
			return first.height, out, p.status
		}
		if p.height != first.height || p.size != first.size || len(p.data) == 0 || len(p.data) > s.sizer.full {
			t.Fatalf("piece at %d: height %d size %d len %d", len(out), p.height, p.size, len(p.data))
		}
		out = append(out, p.data...)
	}
	return first.height, out, http.StatusOK
}

func TestSnapshotServedInPieces(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(5)
	s := &snapServer{store: w.app.store, sizer: testSizer(1 << 10)}
	if fmt.Sprint(w.heights()) != "[2 4]" || fmt.Sprint(s.store.Served()) != "[2 4]" {
		t.Fatalf("files %v, served %v", w.heights(), s.store.Served())
	}
	for _, c := range []struct {
		below  uint64
		height uint64
		status int
	}{
		{100, 4, http.StatusOK},
		{5, 4, http.StatusOK},
		{4, 2, http.StatusOK},
		{3, 2, http.StatusOK},
		{2, 0, http.StatusNotFound},
		{0, 0, http.StatusNotFound},
	} {
		h, b, status := download(t, s, c.below)
		if status != c.status || h != c.height {
			t.Fatalf("below %d: height %d status %d", c.below, h, status)
		}
		if status != http.StatusOK {
			continue
		}
		if len(b) <= s.sizer.full || !bytes.Equal(b, w.snapshotFile(int64(h))) {
			t.Fatalf("below %d: %d bytes do not match the file", c.below, len(b))
		}
		verifyFile(t, w, b, int(h))
	}
	for _, c := range []struct {
		name   string
		q      []byte
		status int
	}{
		{"height not served", snapQuery(100, 3, 0), http.StatusGone},
		{"height above", snapQuery(100, 6, 0), http.StatusGone},
		{"offset at size", snapQuery(100, 4, uint64(len(w.snapshotFile(4)))), http.StatusBadRequest},
		{"offset past size", snapQuery(100, 4, 1<<40), http.StatusBadRequest},
		{"too large", snapQuery(1<<62+1, 0, 0), http.StatusBadRequest},
		{"two fields", codec.AppendUint(codec.AppendUint(codec.AppendArray(nil, 2), 5), 0), http.StatusBadRequest},
		{"trailing", append(snapQuery(5, 0, 0), 0), http.StatusBadRequest},
		{"long", append(snapQuery(5, 0, 0), make([]byte, maxSnapshotQuery)...), http.StatusBadRequest},
		{"empty", nil, http.StatusBadRequest},
	} {
		if p := askSnapshot(t, s, c.q); p.status != c.status {
			t.Fatalf("%s: %d", c.name, p.status)
		}
	}
	last := askSnapshot(t, s, snapQuery(100, 4, uint64(len(w.snapshotFile(4))-1)))
	if last.status != http.StatusOK || len(last.data) != 1 {
		t.Fatalf("last byte: %+v", last)
	}
}

func TestSnapshotGoneAfterPrune(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(3)
	s := &snapServer{store: w.app.store, sizer: testSizer(1 << 10)}
	first := askSnapshot(t, s, snapQuery(100, 0, 0))
	if first.status != http.StatusOK || first.height != 2 {
		t.Fatalf("first piece: %+v", first)
	}
	w.blocks(4)
	if fmt.Sprint(w.heights()) != "[4 6]" || fmt.Sprint(s.store.Served()) != "[4 6]" {
		t.Fatalf("files %v, served %v", w.heights(), s.store.Served())
	}
	if p := askSnapshot(t, s, snapQuery(100, 2, uint64(len(first.data)))); p.status != http.StatusGone {
		t.Fatalf("a removed snapshot: %d", p.status)
	}
	if h, _, status := download(t, s, 100); status != http.StatusOK || h != 6 {
		t.Fatalf("after the prune: %d %d", h, status)
	}
}

func TestOnlyCheckedSnapshotsServed(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(5)
	a := newApp(t, w.dir, fold.Ed25519P256{})
	s := &snapServer{store: a.store, sizer: testSizer(1 << 20)}
	if fmt.Sprint(a.store.Served()) != "[4]" {
		t.Fatalf("served after a restart: %v", a.store.Served())
	}
	if p := askSnapshot(t, s, snapQuery(100, 2, 0)); p.status != http.StatusGone {
		t.Fatalf("an older file not checked at start: %d", p.status)
	}
	if _, _, status := download(t, s, 4); status != http.StatusNotFound {
		t.Fatalf("below 4: %d", status)
	}
	w.replayOn(a)
	w.app = a
	w.blocks(1)
	if fmt.Sprint(w.heights()) != "[4 6]" || fmt.Sprint(a.store.Served()) != "[4 6]" {
		t.Fatalf("files %v, served %v", w.heights(), a.store.Served())
	}
	sp := snapshot.DefaultParams()
	empty, err := OpenStore(t.TempDir(), 2, &sp)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, status := download(t, &snapServer{store: empty, sizer: testSizer(1 << 20)}, 100); status != http.StatusNotFound {
		t.Fatalf("a store with nothing loaded: %d", status)
	}
}

func FuzzSnapshotQuery(f *testing.F) {
	f.Add(snapQuery(5, 0, 0))
	f.Add(snapQuery(1<<62, 4, 1<<20))
	f.Add([]byte{0x83, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		d := codec.NewDecoder(b)
		below, height, off, err := snapshotQuery(&d)
		if err != nil {
			return
		}
		if below > 1<<62 || height > 1<<62 || off > 1<<62 || !bytes.Equal(snapQuery(below, height, off), b) {
			t.Fatalf("%x decoded as %d %d %d", b, below, height, off)
		}
	})
}

func TestEveryRouteBoundsItsBodyUnread(t *testing.T) {
	cfg := DefaultNodeConfig(t.TempDir())
	n := &Node{calls: limit.NewRequests(4, 4, time.Second, time.Minute), boxes: &mailboxes{}, cfg: cfg, rpc: http.NotFoundHandler()}
	h := n.handler()
	for path, bound := range map[string]int64{
		"/fresh": maxFreshRequest, "/endpoint": maxRecord, "/endpoints": cfg.Endpoints.bodyLimit(true), "/member-endpoints": cfg.Endpoints.memberLimit(),
		"/blocks": maxBlocksQuery, "/snapshot": maxSnapshotQuery, "/introduce": maxTxBytes, "/anchor-set": maxTxBytes,
		"/invite/open": invite.MaxOpen, "/invite/put": invite.MaxPut, "/invite/get": invite.MaxGet, "/invite/close": invite.MaxGet,
		"/": cfg.MaxRPCBody, "/status": 0,
	} {
		read := false
		r := httptest.NewRequest(http.MethodPost, path, readerFunc(func([]byte) (int, error) {
			read = true
			return 0, io.EOF
		}))
		r.ContentLength = bound + 1
		rec := httptest.NewRecorder()
		h.ServeHTTP(deadlines{rec}, r)
		if rec.Code != http.StatusBadRequest || read {
			t.Errorf("%s with %d bytes declared: %d, read %v", path, bound+1, rec.Code, read)
		}
	}
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

func TestRPCBodyOnlyOnACall(t *testing.T) {
	var got []string
	n := &Node{calls: limit.NewRequests(4, 4, time.Second, time.Minute), boxes: &mailboxes{}, cfg: NodeConfig{MaxRPCBody: 64},
		rpc: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			got = append(got, string(b))
		})}
	h := n.handler()
	for _, c := range []struct {
		method, path, body string
		code               int
	}{
		{http.MethodGet, "/status", "", http.StatusOK},
		{http.MethodGet, "/status", "x", http.StatusBadRequest},
		{http.MethodGet, "/", "x", http.StatusBadRequest},
		{http.MethodPut, "/", "x", http.StatusBadRequest},
		{http.MethodPost, "/", `{"method":"status"}`, http.StatusOK},
		{http.MethodPost, "/", strings.Repeat("x", 65), http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(deadlines{rec}, httptest.NewRequest(c.method, c.path, strings.NewReader(c.body)))
		if rec.Code != c.code {
			t.Fatalf("%s %s with %d bytes: %d, want %d", c.method, c.path, len(c.body), rec.Code, c.code)
		}
	}
	if len(got) != 2 || got[0] != "" || got[1] != `{"method":"status"}` {
		t.Fatalf("the proxy got %q", got)
	}
}

func TestRPCHasItsOwnLimit(t *testing.T) {
	hold, entered := make(chan struct{}), make(chan struct{}, 4)
	n := &Node{calls: limit.NewRequests(1, 1, time.Second, time.Minute), boxes: &mailboxes{}, cfg: NodeConfig{MaxRPCBody: 64},
		rpc: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-hold
		})}
	h := n.handler()
	ask := func() int {
		r := httptest.NewRequest(http.MethodGet, "/block?height=1", nil)
		r.RemoteAddr = "192.0.2.1:1000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(deadlines{rec}, r)
		return rec.Code
	}
	first := make(chan int, 1)
	go func() { first <- ask() }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the first RPC call never reached the proxy")
	}
	second := make(chan int, 1)
	go func() { second <- ask() }()
	select {
	case code := <-second:
		if code != http.StatusTooManyRequests {
			t.Fatalf("a second RPC call beside a held one: %d", code)
		}
	case <-entered:
		close(hold)
		t.Fatal("a second RPC call went past the limit")
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	close(hold)
	if code := <-first; code != http.StatusOK {
		t.Fatalf("the held call: %d", code)
	}
}

func TestRPCLimitsConfig(t *testing.T) {
	for _, c := range []struct {
		name                      string
		total, per, burst, shared int
		why                       string
	}{
		{"defaults", 256, 4, 16, 64, ""},
		{"a share of one place", 64, 1, 16, 64, ""},
		{"without a reserve", 256, 4, 16, 0, ""},
		{"the burst at the share", 256, 4, 4, 64, ""},
		{"fewer than 64 sources take every place", 252, 4, 16, 64, "rpc_max_requests 252"},
		{"fewer than 64 sources without a reserve", 16, 4, 16, 0, "rpc_max_requests 16"},
		{"fewer than 64 sources with the burst at the share", 16, 4, 4, 64, "rpc_max_requests 16"},
		{"one place", 1, 1, 1, 0, "rpc_max_requests 1"},
		{"no share", 4, 0, 16, 0, "rpc_max_requests_per_source 0 "},
		{"a share above the total", 4, 5, 16, 0, "rpc_max_requests 4 "},
		{"as many as the connections", 4096, 4, 16, 0, "rpc_max_requests 4096 is not below"},
		{"a burst below the share", 256, 4, 3, 64, "rpc_burst_per_source 3"},
		{"a negative reserve", 256, 4, 16, -1, "rpc_shared_requests -1"},
		{"a reserve that reaches the connections", 256, 4, 16, 4096 - 256, "rpc_shared_requests 3840"},
		{"a reserve just below the connections", 256, 4, 16, 4096 - 257, ""},
	} {
		cfg := DefaultNodeConfig(t.TempDir())
		if c.name == "defaults" && (cfg.RPCMaxRequests != c.total || cfg.RPCSourceRequests != c.per || cfg.RPCBurstRequests != c.burst || cfg.RPCSharedRequests != c.shared) {
			t.Fatalf("defaults %d %d %d %d", cfg.RPCMaxRequests, cfg.RPCSourceRequests, cfg.RPCBurstRequests, cfg.RPCSharedRequests)
		}
		cfg.RPCMaxRequests, cfg.RPCSourceRequests, cfg.RPCBurstRequests, cfg.RPCSharedRequests = c.total, c.per, c.burst, c.shared
		err := cfg.Validate()
		if c.why == "" && err != nil || c.why != "" && (!errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), c.why)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestRequestLimitsFromTheConfig(t *testing.T) {
	cfg := DefaultNodeConfig(t.TempDir())
	cfg.ServiceHeaderMS, cfg.ServiceTimeoutMS, cfg.Blocks.MaxRequests, cfg.Blocks.SourceRequests, cfg.RPCMaxRequests, cfg.RPCSourceRequests, cfg.RPCBurstRequests, cfg.RPCSharedRequests = 1234, 4321, 11, 3, 7, 2, 5, 9
	heavy, calls := requestLimits(&cfg)
	if want := limit.NewRequests(11, 3, 1234*time.Millisecond, 4321*time.Millisecond); !reflect.DeepEqual(heavy, want) {
		t.Fatalf("heavy %+v, want %+v", heavy, want)
	}
	if want := limit.NewCalls(7, 2, 5, 9, 1234*time.Millisecond, 4321*time.Millisecond); !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls %+v, want %+v", calls, want)
	}
	cfg.Blocks.LightBytes, cfg.Blocks.MaxBytes = 5<<10, 3<<20
	store := &Store{}
	index, snaps, calls := downloads(&cfg, nil, store)
	if want := limit.NewRequests(11, 3, 1234*time.Millisecond, 4321*time.Millisecond); !reflect.DeepEqual(index.sizer.heavy, want) {
		t.Fatalf("download pool %+v, want %+v", index.sizer.heavy, want)
	}
	if want := limit.NewCalls(7, 2, 5, 9, 1234*time.Millisecond, 4321*time.Millisecond); !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls %+v, want %+v", calls, want)
	}
	if snaps.sizer != index.sizer || snaps.store != store || index.sizer.light != 5<<10 || index.sizer.full != 3<<20 || index.cfg != cfg.Blocks {
		t.Fatalf("snapshots %+v, blocks %+v", snaps.sizer, index.sizer)
	}
}

type deadlines struct{ *httptest.ResponseRecorder }

func (deadlines) SetReadDeadline(time.Time) error { return nil }
