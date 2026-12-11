package anchor

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/snapstart"
)

var (
	testSource  = netip.MustParseAddr("192.0.2.1")
	otherSource = netip.MustParseAddr("198.51.100.1")
)

type loadingBlocks struct {
	*fakeBlocks
	mu     sync.Mutex
	loaded []int64
}

func (l *loadingBlocks) LoadBlock(h int64) *types.Block {
	l.mu.Lock()
	l.loaded = append(l.loaded, h)
	l.mu.Unlock()
	return l.fakeBlocks.LoadBlock(h)
}

func bySizeBlocks() *loadingBlocks {
	f := newFakeBlocks(nil, 6)
	for h, n := range map[int64]int{2: 100, 3: 100, 4: 2000, 5: 5000} {
		f.blocks[h] = fakeBlock(h, []types.Tx{bytes.Repeat([]byte{byte(h)}, n)})
	}
	return &loadingBlocks{fakeBlocks: f}
}

func blocksQueryBody(from, to uint64, withTo bool) []byte {
	q := codec.AppendArray(nil, 3)
	return codec.AppendBool(codec.AppendUint(codec.AppendUint(q, from), to), withTo)
}

func sizedIndex(store blockStore, heavy *limit.Sources) *blockIndex {
	return newBlockIndex(BlocksConfig{MaxBlocks: 64, MaxBytes: 1 << 20, LightBytes: 4 << 10, MaxRequests: 1, SourceRequests: 1}, store, heavy)
}

func TestSizerTake(t *testing.T) {
	for _, c := range []struct {
		name         string
		heavyFull    bool
		first, total int
		budget       int
		took, ok     bool
	}{
		{"small, heavy free", false, 10, 100, 1000, false, true},
		{"small, heavy full", true, 10, 100, 1000, false, true},
		{"exactly light", true, 1000, 1000, 1000, false, true},
		{"exactly light, heavy free", false, 1000, 1000, 1000, false, true},
		{"large, heavy free", false, 10, 1001, 9000, true, true},
		{"large, heavy full, small first", true, 10, 1001, 1000, false, true},
		{"large, heavy full, first exactly light", true, 1000, 1001, 1000, false, true},
		{"large, heavy full, large first", true, 1001, 1001, 0, false, false},
		{"large first, heavy free", false, 1001, 1001, 9000, true, true},
	} {
		heavy := limit.New(1, 1)
		if c.heavyFull && !heavy.Take(otherSource) {
			t.Fatal("the heavy place is not free")
		}
		z := sizer{heavy: heavy, light: 1000, full: 9000}
		budget, took, ok := z.take(testSource, c.first, c.total)
		if budget != c.budget || took != c.took || ok != c.ok {
			t.Errorf("%s: %d %v %v, want %d %v %v", c.name, budget, took, ok, c.budget, c.took, c.ok)
		}
		if !c.heavyFull && heavy.Take(otherSource) == took {
			t.Errorf("%s: the heavy place is taken %v", c.name, !took)
		}
	}
}

func TestBlocksBySize(t *testing.T) {
	for _, c := range []struct {
		name      string
		heavyFull bool
		from, to  uint64
		withTo    bool
		code      int
		heights   []int64
		last      uint64
		notLoaded int64
	}{
		{"a head check with the heavy pool full", true, 3, 4, true, http.StatusOK, []int64{4}, 4, 0},
		{"an empty head with the heavy pool full", true, 5, 6, true, http.StatusOK, []int64{6}, 6, 0},
		{"a large range cut to the light budget", true, 0, 6, false, http.StatusOK, []int64{2, 3, 4}, 4, 5},
		{"a large first block with the heavy pool full", true, 4, 6, false, http.StatusTooManyRequests, nil, 0, 5},
		{"a large range with the heavy pool free", false, 0, 6, false, http.StatusOK, []int64{2, 3, 4, 5}, 6, 0},
		{"a large first block with the heavy pool free", false, 4, 6, true, http.StatusOK, []int64{5, 6}, 6, 0},
	} {
		store := bySizeBlocks()
		heavy := limit.New(1, 1)
		if c.heavyFull && !heavy.Take(otherSource) {
			t.Fatal("the heavy place is not free")
		}
		x := sizedIndex(store, heavy)
		w := httptest.NewRecorder()
		x.serve(w, httptest.NewRequest(http.MethodPost, "/blocks", bytes.NewReader(blocksQueryBody(c.from, c.to, c.withTo))))
		if w.Code != c.code {
			t.Errorf("%s: %d", c.name, w.Code)
			continue
		}
		if c.notLoaded != 0 && slices.Contains(store.loaded, c.notLoaded) {
			t.Errorf("%s: block %d loaded", c.name, c.notLoaded)
		}
		if !c.heavyFull && !heavy.Take(otherSource) {
			t.Errorf("%s: the heavy place was not released", c.name)
		}
		if w.Code != http.StatusOK {
			continue
		}
		g := decodeBlocks(t, w.Body.Bytes(), store.fakeBlocks)
		if !slices.Equal(g.heights, c.heights) || g.last != c.last {
			t.Errorf("%s: heights %v up to %d, want %v up to %d", c.name, g.heights, g.last, c.heights, c.last)
		}
		if c.heavyFull && w.Body.Len() > x.sizer.light+1024 {
			t.Errorf("%s: %d bytes under the light budget", c.name, w.Body.Len())
		}
	}
}

type blockingWriter struct {
	*httptest.ResponseRecorder
	writing chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (b *blockingWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.writing) })
	<-b.resume
	return b.ResponseRecorder.Write(p)
}

func TestHeavyPlaceHeldWhileWriting(t *testing.T) {
	store := bySizeBlocks()
	heavy := limit.New(1, 1)
	x := sizedIndex(store, heavy)
	w := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), writing: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		x.serve(w, httptest.NewRequest(http.MethodPost, "/blocks", bytes.NewReader(blocksQueryBody(0, 6, false))))
		close(done)
	}()
	select {
	case <-w.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	if heavy.Take(otherSource) {
		t.Fatal("the heavy place is free while a large page is written")
	}
	close(w.resume)
	<-done
	if w.Code != http.StatusOK || !heavy.Take(otherSource) {
		t.Fatalf("after the write: %d, the heavy place still taken", w.Code)
	}
}

func TestSnapshotBySize(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(3)
	for _, c := range []struct {
		name      string
		light     int
		heavyFull bool
		want      func(size int) int
	}{
		{"small with the heavy pool full", 1 << 20, true, func(size int) int { return size }},
		{"large with the heavy pool full", 64, true, func(int) int { return 64 }},
		{"large with the heavy pool free", 64, false, func(size int) int { return size }},
	} {
		heavy := limit.New(1, 1)
		if c.heavyFull && !heavy.Take(otherSource) {
			t.Fatal("the heavy place is not free")
		}
		s := &snapServer{store: w.app.store, sizer: sizer{heavy: heavy, light: c.light, full: 1 << 20}}
		p := askSnapshot(t, s, snapQuery(100, 0, 0))
		if p.status != http.StatusOK || int(p.size) <= 64 {
			t.Fatalf("%s: %d, size %d", c.name, p.status, p.size)
		}
		if len(p.data) != c.want(int(p.size)) {
			t.Errorf("%s: %d bytes of %d", c.name, len(p.data), p.size)
		}
		if !c.heavyFull && !heavy.Take(otherSource) {
			t.Errorf("%s: the heavy place was not released", c.name)
		}
	}
}

func TestServiceLimitsByPool(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(3)
	heavy := limit.New(1, 1)
	if !heavy.Take(otherSource) {
		t.Fatal("the heavy place is not free")
	}
	x := sizedIndex(bySizeBlocks(), heavy)
	n := &Node{index: x, snaps: &snapServer{store: w.app.store, sizer: sizer{heavy: heavy, light: 64, full: 1 << 20}}, calls: limit.New(4, 1), boxes: &mailboxes{}, rpc: http.NotFoundHandler(), cfg: NodeConfig{MaxRPCBody: 1 << 20}}
	h := n.handler()
	ask := func(path string, body []byte) int {
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(deadlines{rec}, r)
		return rec.Code
	}
	cases := []struct {
		path string
		body []byte
	}{{"/blocks", blocksQueryBody(3, 4, true)}, {"/snapshot", snapQuery(100, 0, 0)}}
	for _, c := range cases {
		if code := ask(c.path, c.body); code != http.StatusOK {
			t.Fatalf("%s with the heavy pool full: %d", c.path, code)
		}
	}
	if !n.calls.Take(testSource) {
		t.Fatal("the calls place is not free")
	}
	for _, c := range append(cases, struct {
		path string
		body []byte
	}{"/introduce", []byte{0}}, struct {
		path string
		body []byte
	}{"/anchor-set", []byte{0}}) {
		if code := ask(c.path, c.body); code != http.StatusTooManyRequests {
			t.Fatalf("%s from a source at the calls limit: %d", c.path, code)
		}
	}
	if code := ask("/fresh", []byte{0}); code == http.StatusTooManyRequests {
		t.Fatalf("/fresh shares the calls limit: %d", code)
	}
	n.calls.Release(testSource)
	for _, c := range cases {
		if code := ask(c.path, c.body); code != http.StatusOK {
			t.Fatalf("%s after release: %d", c.path, code)
		}
	}
}

func TestBlocksConfigLightBytes(t *testing.T) {
	for _, c := range []struct {
		light, max int
		ok         bool
	}{
		{64 << 10, 4 << 20, true},
		{4 << 10, 4 << 20, true},
		{4<<10 - 1, 4 << 20, false},
		{1 << 20, 1 << 20, true},
		{1<<20 + 1, 1 << 20, false},
		{0, 4 << 20, false},
	} {
		cfg := DefaultBlocksConfig()
		if cfg.LightBytes != 256<<10 {
			t.Fatalf("default %d", cfg.LightBytes)
		}
		cfg.LightBytes, cfg.MaxBytes = c.light, c.max
		if err := cfg.Validate(64); (err == nil) != c.ok {
			t.Errorf("%d of %d: %v", c.light, c.max, err)
		}
	}
}

func TestIndexKeepsBlockSizes(t *testing.T) {
	store := bySizeBlocks()
	x := sizedIndex(store, limit.New(1, 1))
	x.extend(6)
	for _, b := range x.blocks {
		if want := store.blocks[b.height].Size(); b.size != want {
			t.Errorf("block %d: size %d, want %d", b.height, b.size, want)
		}
	}
	if len(x.blocks) != 4 {
		t.Fatalf("indexed %v", indexed(x))
	}
}

func TestClientsReadLightAnswers(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(3)
	heavy := limit.New(1, 1)
	if !heavy.Take(otherSource) {
		t.Fatal("the heavy place is not free")
	}
	store := bySizeBlocks()
	n := &Node{index: sizedIndex(store, heavy), snaps: &snapServer{store: w.app.store, sizer: sizer{heavy: heavy, light: 64, full: 1 << 20}}, calls: limit.New(4, 4), boxes: &mailboxes{}, rpc: http.NotFoundHandler()}
	srv := httptest.NewServer(n.handler())
	defer srv.Close()
	c, err := snapstart.NewHTTPBlocks(srv.URL, srv.Client(), 5*time.Second, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	heights := func(p snapstart.Page) []int64 {
		var hs []int64
		for _, b := range p.Blocks {
			hs = append(hs, b.Header.Height)
		}
		return hs
	}
	if p, err := c.Through(ctx, 3, 4); err != nil || p.Last != 4 || !slices.Equal(heights(p), []int64{4}) {
		t.Fatalf("a head check: %v %v", heights(p), err)
	}
	if p, err := c.Through(ctx, 5, 6); err != nil || p.Last != 6 || !slices.Equal(heights(p), []int64{6}) {
		t.Fatalf("an empty head: %v %v", heights(p), err)
	}
	p, err := c.Through(ctx, 0, 6)
	if err != nil || p.Last != 4 || !slices.Equal(heights(p), []int64{2, 3, 4}) {
		t.Fatalf("a cut page: %d %v %v", p.Last, heights(p), err)
	}
	if _, err := c.Through(ctx, 4, 6); err == nil {
		t.Fatal("a large first block passed the light budget")
	}
	heavy.Release(otherSource)
	if p, err := c.Through(ctx, 4, 6); err != nil || p.Last != 6 || !slices.Equal(heights(p), []int64{5, 6}) {
		t.Fatalf("after release: %v %v", heights(p), err)
	}
	if !heavy.Take(otherSource) {
		t.Fatal("the heavy place was not released")
	}
	first, err := c.Piece(ctx, 100, 0, 0)
	if err != nil || len(first.Data) != 64 || first.Size <= 64 {
		t.Fatalf("the first light piece: %d of %d, %v", len(first.Data), first.Size, err)
	}
	got := first.Data
	for uint64(len(got)) < first.Size {
		p, err := c.Piece(ctx, 100, first.Height, uint64(len(got)))
		if err != nil || len(p.Data) > 64 {
			t.Fatalf("a piece at %d: %d bytes, %v", len(got), len(p.Data), err)
		}
		got = append(got, p.Data...)
	}
	if !bytes.Equal(got, w.snapshotFile(int64(first.Height))) {
		t.Fatal("the snapshot read in light pieces differs from the file")
	}
}

func TestHeavyPlaceReleasedOnError(t *testing.T) {
	store := bySizeBlocks()
	heavy := limit.New(1, 1)
	x := sizedIndex(store, heavy)
	x.extend(6)
	delete(store.blocks, 3)
	w := httptest.NewRecorder()
	x.serve(w, httptest.NewRequest(http.MethodPost, "/blocks", bytes.NewReader(blocksQueryBody(0, 6, false))))
	if w.Code != http.StatusGone || !heavy.Take(otherSource) {
		t.Fatalf("a page that failed: %d, the heavy place still taken", w.Code)
	}
}

func TestPageCapHoldsPastTheSizes(t *testing.T) {
	store := bySizeBlocks()
	x := newBlockIndex(BlocksConfig{MaxBlocks: 64, MaxBytes: 1 << 20}, store, limit.New(1, 1))
	five, err := x.record(5, 6)
	if err != nil {
		t.Fatal(err)
	}
	six, err := x.record(6, 6)
	if err != nil {
		t.Fatal(err)
	}
	x.cfg.MaxBytes = len(five) + len(six) - 1
	x.sizer.full = x.cfg.MaxBytes
	res, err := answerAll(x, 4, 6, true)
	if err != nil {
		t.Fatal(err)
	}
	if g := decodeBlocks(t, res, store.fakeBlocks); !slices.Equal(g.heights, []int64{5}) || g.last != 5 {
		t.Fatalf("heights %v up to %d", g.heights, g.last)
	}
}

type panickingBlocks struct{ *loadingBlocks }

func (p panickingBlocks) LoadBlock(int64) *types.Block { panic("broken store") }

func TestHeavyPlaceReleasedOnPanic(t *testing.T) {
	heavy := limit.New(1, 1)
	x := sizedIndex(panickingBlocks{bySizeBlocks()}, heavy)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("no panic")
			}
		}()
		x.serve(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/blocks", bytes.NewReader(blocksQueryBody(0, 6, false))))
	}()
	if !heavy.Take(otherSource) {
		t.Fatal("a panic kept the heavy place")
	}
}

func TestHeavyPlaceHeldWhileWritingASnapshot(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(3)
	heavy := limit.New(1, 1)
	s := &snapServer{store: w.app.store, sizer: sizer{heavy: heavy, light: 64, full: 1 << 20}}
	bw := &blockingWriter{ResponseRecorder: httptest.NewRecorder(), writing: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		s.serve(bw, httptest.NewRequest(http.MethodPost, "/snapshot", bytes.NewReader(snapQuery(100, 0, 0))))
		close(done)
	}()
	select {
	case <-bw.writing:
	case <-time.After(5 * time.Second):
		t.Fatal("no answer")
	}
	if heavy.Take(otherSource) {
		t.Fatal("the heavy place is free while a large piece is written")
	}
	close(bw.resume)
	<-done
	if bw.Code != http.StatusOK || !heavy.Take(otherSource) {
		t.Fatalf("after the write: %d, the heavy place still taken", bw.Code)
	}
}

func TestPageSizeIsTheSumOfItsBlocks(t *testing.T) {
	for _, heavyFull := range []bool{false, true} {
		store := bySizeBlocks()
		heavy := limit.New(1, 1)
		if heavyFull && !heavy.Take(otherSource) {
			t.Fatal("the heavy place is not free")
		}
		x := sizedIndex(store, heavy)
		x.sizer.light = store.blocks[4].Size()
		w := httptest.NewRecorder()
		x.serve(w, httptest.NewRequest(http.MethodPost, "/blocks", bytes.NewReader(blocksQueryBody(1, 4, false))))
		if w.Code != http.StatusOK {
			t.Fatalf("heavy full %v: %d", heavyFull, w.Code)
		}
		g := decodeBlocks(t, w.Body.Bytes(), store.fakeBlocks)
		full := slices.Equal(g.heights, []int64{2, 3, 4}) && g.last == 4
		if full == heavyFull {
			t.Errorf("heavy full %v: heights %v up to %d", heavyFull, g.heights, g.last)
		}
	}
}

func TestHeavyPlaceCountedPerSource(t *testing.T) {
	w := newNet(t, 4)
	w.blocks(3)
	heavy := limit.New(2, 1)
	if !heavy.Take(testSource) {
		t.Fatal("the heavy place is not free")
	}
	store := bySizeBlocks()
	x := sizedIndex(store, heavy)
	rec := httptest.NewRecorder()
	x.serve(rec, httptest.NewRequest(http.MethodPost, "/blocks", bytes.NewReader(blocksQueryBody(0, 6, false))))
	if g := decodeBlocks(t, rec.Body.Bytes(), store.fakeBlocks); rec.Code != http.StatusOK || g.last != 4 {
		t.Fatalf("blocks from a source at its limit: %d up to %d", rec.Code, g.last)
	}
	s := &snapServer{store: w.app.store, sizer: sizer{heavy: heavy, light: 64, full: 1 << 20}}
	if p := askSnapshot(t, s, snapQuery(100, 0, 0)); p.status != http.StatusOK || len(p.data) != 64 {
		t.Fatalf("a snapshot from a source at its limit: %d, %d bytes", p.status, len(p.data))
	}
}
