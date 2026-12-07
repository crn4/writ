package anchor

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fold"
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

func download(t testing.TB, s *snapServer, below uint64) (uint64, []byte, int) {
	t.Helper()
	first := askSnapshot(t, s, snapQuery(below, 0, 0))
	if first.status != http.StatusOK {
		return 0, nil, first.status
	}
	if int64(len(first.data)) > s.piece || int64(len(first.data)) < min(s.piece, int64(first.size)) {
		t.Fatalf("first piece: %d bytes of %d", len(first.data), first.size)
	}
	out := first.data
	for uint64(len(out)) < first.size {
		p := askSnapshot(t, s, snapQuery(below, first.height, uint64(len(out))))
		if p.status != http.StatusOK {
			return first.height, out, p.status
		}
		if p.height != first.height || p.size != first.size || len(p.data) == 0 || int64(len(p.data)) > s.piece {
			t.Fatalf("piece at %d: height %d size %d len %d", len(out), p.height, p.size, len(p.data))
		}
		out = append(out, p.data...)
	}
	return first.height, out, http.StatusOK
}

func TestSnapshotServedInPieces(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(5)
	s := &snapServer{store: w.app.store, piece: 1 << 10}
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
		if len(b) <= int(s.piece) || !bytes.Equal(b, w.snapshotFile(int64(h))) {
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
	s := &snapServer{store: w.app.store, piece: 1 << 10}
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
	s := &snapServer{store: a.store, piece: 1 << 20}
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
	if _, _, status := download(t, &snapServer{store: empty, piece: 1 << 20}, 100); status != http.StatusNotFound {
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

func TestServiceLimitsHeavyRequests(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(3)
	resp, err := newResponder(chainID, key(t, "fresh"))
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{resp: resp, index: newBlockIndex(DefaultBlocksConfig(), nil), snaps: &snapServer{store: w.app.store, piece: 1 << 20},
		heavy: limit.New(2, 1), calls: limit.New(2, 1), boxes: &mailboxes{}, rpc: http.NotFoundHandler(), cfg: NodeConfig{MaxRPCBody: 1 << 20}}
	h := n.handler()
	ask := func(path string, body []byte) int {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		r.RemoteAddr = "192.0.2.1:1000"
		rec := httptest.NewRecorder()
		h.ServeHTTP(deadlines{rec}, r)
		return rec.Code
	}
	if code := ask("/snapshot", snapQuery(100, 0, 0)); code != http.StatusOK {
		t.Fatalf("a snapshot under the limit: %d", code)
	}
	src, _ := netip.ParseAddr("192.0.2.1")
	if !n.heavy.Take(src) {
		t.Fatal("the slot is not free")
	}
	for _, path := range []string{"/blocks", "/snapshot"} {
		if code := ask(path, snapQuery(100, 0, 0)); code != http.StatusTooManyRequests {
			t.Fatalf("%s from a source at its limit: %d", path, code)
		}
	}
	if code := ask("/fresh", []byte{0}); code == http.StatusTooManyRequests {
		t.Fatalf("/fresh shares the limit: %d", code)
	}
	n.heavy.Release(src)
	if !n.calls.Take(src) {
		t.Fatal("the RPC slot is not free")
	}
	for _, path := range []string{"/introduce", "/anchor-set"} {
		if code := ask(path, []byte{0}); code != http.StatusTooManyRequests {
			t.Fatalf("%s from a source at the RPC limit: %d", path, code)
		}
	}
	n.calls.Release(src)
	if code := ask("/snapshot", snapQuery(100, 0, 0)); code != http.StatusOK {
		t.Fatalf("after release: %d", code)
	}
}

func TestRPCHasItsOwnLimit(t *testing.T) {
	hold, entered := make(chan struct{}), make(chan struct{}, 4)
	n := &Node{heavy: limit.NewRequests(4, 4, time.Second), calls: limit.NewRequests(1, 1, time.Second), boxes: &mailboxes{}, cfg: NodeConfig{MaxRPCBody: 64},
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
	<-entered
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
	src, _ := netip.ParseAddr("192.0.2.1")
	for range 4 {
		if !n.heavy.Take(src) {
			t.Fatal("the download limit is taken by RPC")
		}
	}
	close(hold)
	if code := <-first; code != http.StatusOK {
		t.Fatalf("the held call: %d", code)
	}
}

func TestRPCLimitsConfig(t *testing.T) {
	for _, c := range []struct {
		total, per int
		ok         bool
	}{
		{16, 4, true},
		{1, 1, true},
		{4, 0, false},
		{4, 5, false},
		{1024, 4, false},
	} {
		cfg := DefaultNodeConfig(t.TempDir())
		cfg.RPCMaxRequests, cfg.RPCSourceRequests = c.total, c.per
		if err := cfg.Validate(); (err == nil) != c.ok {
			t.Errorf("%d/%d: %v", c.total, c.per, err)
		}
	}
}

func TestRequestLimitsFromTheConfig(t *testing.T) {
	cfg := DefaultNodeConfig(t.TempDir())
	cfg.ServiceHeaderMS, cfg.Blocks.MaxRequests, cfg.Blocks.SourceRequests, cfg.RPCMaxRequests, cfg.RPCSourceRequests = 1234, 11, 3, 7, 2
	heavy, calls := requestLimits(&cfg)
	if want := limit.NewRequests(11, 3, 1234*time.Millisecond); !reflect.DeepEqual(heavy, want) {
		t.Fatalf("heavy %+v, want %+v", heavy, want)
	}
	if want := limit.NewRequests(7, 2, 1234*time.Millisecond); !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls %+v, want %+v", calls, want)
	}
}

type deadlines struct{ *httptest.ResponseRecorder }

func (deadlines) SetReadDeadline(time.Time) error { return nil }
