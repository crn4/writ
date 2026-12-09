package anchor

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/codec"
)

type fakeBlocks struct {
	base   int64
	blocks map[int64]*types.Block
	seen   map[int64]bool
}

func newFakeBlocks(txs map[int64]int, top int64) *fakeBlocks {
	f := &fakeBlocks{base: 1, blocks: map[int64]*types.Block{}, seen: map[int64]bool{}}
	for h := int64(1); h <= top; h++ {
		var list []types.Tx
		for i := range txs[h] {
			list = append(list, types.Tx{byte(h), byte(i)})
		}
		f.blocks[h] = fakeBlock(h, list)
	}
	return f
}

func fakeBlock(h int64, txs []types.Tx) *types.Block {
	b := types.MakeBlock(h, txs, &types.Commit{Height: h - 1}, nil)
	b.ChainID, b.ProposerAddress, b.Time = chainID, bytes.Repeat([]byte{1}, 20), time.Unix(1_800_000_000+10*h, 0).UTC()
	b.ValidatorsHash = bytes.Repeat([]byte{2}, 32)
	return b
}

func (f *fakeBlocks) Base() int64 { return f.base }
func (f *fakeBlocks) Height() int64 {
	var top int64
	for h := range f.blocks {
		top = max(top, h)
	}
	return top
}
func (f *fakeBlocks) LoadBlockMeta(h int64) *types.BlockMeta {
	b := f.blocks[h]
	if b == nil || h < f.base {
		return nil
	}
	return &types.BlockMeta{Header: b.Header, NumTxs: len(b.Txs), BlockSize: b.Size()}
}
func (f *fakeBlocks) LoadBlock(h int64) *types.Block {
	if h < f.base {
		return nil
	}
	return f.blocks[h]
}
func (f *fakeBlocks) LoadBlockCommit(h int64) *types.Commit {
	if f.blocks[h+1] == nil {
		return nil
	}
	return &types.Commit{Height: h, Round: 0}
}
func (f *fakeBlocks) LoadSeenCommit(h int64) *types.Commit {
	f.seen[h] = true
	return &types.Commit{Height: h, Round: 7}
}

type gotBlocks struct {
	last    uint64
	heights []int64
	rounds  []int32
	txs     []int
}

func decodeBlocks(t *testing.T, b []byte, f *fakeBlocks) gotBlocks {
	t.Helper()
	d := codec.NewDecoder(b)
	var g gotBlocks
	if err := d.ArrayOf(2); err != nil {
		t.Fatal(err)
	}
	var err error
	if g.last, err = d.Uint(); err != nil {
		t.Fatal(err)
	}
	n, err := d.Array()
	if err != nil {
		t.Fatal(err)
	}
	for range n {
		var r block.Record
		if err := block.DecodeRecord(&d, &r, unlimited()); err != nil {
			t.Fatal(err)
		}
		h := r.Header.Height
		hash, ok := r.Header.Hash()
		if !ok || !bytes.Equal(hash[:], f.blocks[h].Hash()) {
			t.Fatalf("header %d does not hash to the block", h)
		}
		if data := block.DataHash(r.Txs); !bytes.Equal(data[:], r.Header.Data) {
			t.Fatalf("transactions of %d do not match the header", h)
		}
		if r.Commit.Height != h {
			t.Fatalf("commit of %d is for %d", h, r.Commit.Height)
		}
		g.heights, g.rounds, g.txs = append(g.heights, h), append(g.rounds, r.Commit.Round), append(g.txs, len(r.Txs))
	}
	if d.Done() != nil {
		t.Fatal("trailing bytes")
	}
	return g
}

func TestBlocksAnswer(t *testing.T) {
	txs := map[int64]int{2: 1, 5: 3, 6: 1, 9: 2, 10: 1}
	for _, c := range []struct {
		name     string
		cfg      BlocksConfig
		base     int64
		from, to int64
		heights  []int64
		last     uint64
		err      error
		withTo   bool
	}{
		{"all", DefaultBlocksConfig(), 1, 0, 10, []int64{2, 5, 6, 9, 10}, 10, nil, false},
		{"inside", DefaultBlocksConfig(), 1, 2, 8, []int64{5, 6}, 8, nil, false},
		{"none", DefaultBlocksConfig(), 1, 6, 8, nil, 8, nil, false},
		{"by count", BlocksConfig{MaxBlocks: 2, MaxBytes: 1 << 20}, 1, 0, 10, []int64{2, 5}, 5, nil, false},
		{"count exactly met", BlocksConfig{MaxBlocks: 2, MaxBytes: 1 << 20}, 1, 4, 8, []int64{5, 6}, 6, nil, false},
		{"by bytes, at least one", BlocksConfig{MaxBlocks: 64, MaxBytes: 1}, 1, 0, 10, []int64{2}, 2, nil, false},
		{"reversed", DefaultBlocksConfig(), 1, 5, 5, nil, 0, ErrRange, false},
		{"ahead", DefaultBlocksConfig(), 1, 0, 11, nil, 0, ErrAhead, false},
		{"below the base", DefaultBlocksConfig(), 4, 2, 10, nil, 0, ErrBelowBase, false},
		{"below the base and ahead", DefaultBlocksConfig(), 4, 2, 11, nil, 0, ErrBelowBase, false},
		{"just above the base", DefaultBlocksConfig(), 4, 3, 10, []int64{5, 6, 9, 10}, 10, nil, false},
		{"with an empty to", DefaultBlocksConfig(), 1, 2, 8, []int64{5, 6, 8}, 8, nil, true},
		{"with to in a range without transactions", DefaultBlocksConfig(), 1, 6, 7, []int64{7}, 7, nil, true},
		{"with a busy to", DefaultBlocksConfig(), 1, 0, 6, []int64{2, 5, 6}, 6, nil, true},
		{"with an empty top", DefaultBlocksConfig(), 1, 10, 11, nil, 0, ErrAhead, true},
		{"with to past the count", BlocksConfig{MaxBlocks: 2, MaxBytes: 1 << 20}, 1, 0, 8, []int64{2, 5}, 5, nil, true},
		{"with to when the count fills below it", BlocksConfig{MaxBlocks: 2, MaxBytes: 1 << 20}, 1, 4, 8, []int64{5, 6}, 6, nil, true},
		{"with a busy to twice", DefaultBlocksConfig(), 1, 2, 5, []int64{5}, 5, nil, true},
		{"with to at the count", BlocksConfig{MaxBlocks: 3, MaxBytes: 1 << 20}, 1, 4, 8, []int64{5, 6, 8}, 8, nil, true},
		{"with to cut by bytes", BlocksConfig{MaxBlocks: 64, MaxBytes: 1}, 1, 4, 8, []int64{5}, 5, nil, true},
		{"with to alone", BlocksConfig{MaxBlocks: 64, MaxBytes: 1}, 1, 6, 8, []int64{8}, 8, nil, true},
	} {
		f := newFakeBlocks(txs, 10)
		f.base = c.base
		res, err := answerAll(newBlockIndex(c.cfg, f, limit.New(16, 4)), c.from, c.to, c.withTo)
		if err != c.err {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if err != nil {
			continue
		}
		g := decodeBlocks(t, res, f)
		if !slices.Equal(g.heights, c.heights) || g.last != c.last {
			t.Errorf("%s: heights %v up to %d, want %v up to %d", c.name, g.heights, g.last, c.heights, c.last)
		}
		for i, h := range g.heights {
			if g.txs[i] != txs[h] || (g.rounds[i] == 7) != (h == 10) {
				t.Errorf("%s: block %d: %d transactions, commit round %d", c.name, h, g.txs[i], g.rounds[i])
			}
		}
	}
}

func TestBlocksIndexFollowsTheStore(t *testing.T) {
	f := newFakeBlocks(map[int64]int{2: 1}, 4)
	x := newBlockIndex(DefaultBlocksConfig(), f, limit.New(16, 4))
	if _, err := answerAll(x, 0, 4, false); err != nil {
		t.Fatal(err)
	}
	for h, n := range map[int64]int{5: 0, 6: 2} {
		var list []types.Tx
		for i := range n {
			list = append(list, types.Tx{byte(h), byte(i)})
		}
		f.blocks[h] = fakeBlock(h, list)
	}
	res, err := answerAll(x, 0, 6, false)
	if err != nil {
		t.Fatal(err)
	}
	if g := decodeBlocks(t, res, f); !slices.Equal(g.heights, []int64{2, 6}) {
		t.Fatalf("new blocks: %v", g.heights)
	}
	f.base = 5
	res, err = answerAll(x, 4, 6, false)
	if err != nil {
		t.Fatal(err)
	}
	if g := decodeBlocks(t, res, f); !slices.Equal(g.heights, []int64{6}) {
		t.Fatalf("after pruning: %v", g.heights)
	}
}

func TestBlocksHTTP(t *testing.T) {
	f := newFakeBlocks(map[int64]int{2: 1}, 3)
	x := newBlockIndex(DefaultBlocksConfig(), f, limit.New(16, 4))
	query := func(from, to uint64) []byte {
		b := codec.AppendArray(nil, 3)
		return codec.AppendBool(codec.AppendUint(codec.AppendUint(b, from), to), false)
	}
	old := codec.AppendUint(codec.AppendUint(codec.AppendArray(nil, 2), 0), 3)
	withTo := codec.AppendBool(codec.AppendUint(codec.AppendUint(codec.AppendArray(nil, 3), 1), 3), true)
	for _, c := range []struct {
		name string
		body []byte
		code int
	}{
		{"ok", query(0, 3), http.StatusOK},
		{"with to", withTo, http.StatusOK},
		{"without the flag", old, http.StatusBadRequest},
		{"flag not a bool", codec.AppendUint(codec.AppendUint(codec.AppendUint(codec.AppendArray(nil, 3), 0), 3), 1), http.StatusBadRequest},
		{"reversed", query(3, 1), http.StatusBadRequest},
		{"ahead", query(0, 9), http.StatusNotFound},
		{"garbage", []byte{0x82, 0x01}, http.StatusBadRequest},
		{"trailing", append(query(0, 3), 0), http.StatusBadRequest},
		{"huge", query(0, 1<<63), http.StatusBadRequest},
		{"too long", bytes.Repeat([]byte{0}, maxBlocksQuery+1), http.StatusBadRequest},
	} {
		w := httptest.NewRecorder()
		x.serve(w, httptest.NewRequest(http.MethodPost, "/blocks", bytes.NewReader(c.body)))
		if w.Code != c.code {
			t.Errorf("%s: %d", c.name, w.Code)
		}
	}
	f.base = 3
	w := httptest.NewRecorder()
	x.serve(w, httptest.NewRequest(http.MethodPost, "/blocks", bytes.NewReader(query(0, 3))))
	if w.Code != http.StatusGone {
		t.Fatalf("below the base: %d", w.Code)
	}
}

func answerAll(x *blockIndex, from, to int64, withTo bool) ([]byte, error) {
	picked, top, err := x.pick(from, to, withTo)
	if err != nil {
		return nil, err
	}
	return x.page(picked, from, to, top, x.cfg.MaxBytes)
}

func indexed(x *blockIndex) []int64 {
	var hs []int64
	for _, b := range x.blocks {
		hs = append(hs, b.height)
	}
	return hs
}

func unlimited() *int {
	n := 1 << 40
	return &n
}

type countingBlocks struct {
	*fakeBlocks
	callers int
	started *atomic.Int32
	loads   []atomic.Int32
}

func (c *countingBlocks) LoadBlockMeta(h int64) *types.BlockMeta {
	if c.loads[h].Add(1) == 1 && h == 1 {
		for c.started.Load() < int32(c.callers) {
			runtime.Gosched()
		}
		time.Sleep(50 * time.Millisecond)
	}
	return c.fakeBlocks.LoadBlockMeta(h)
}

func TestBlocksIndexScansEachHeightOnce(t *testing.T) {
	const top = 40
	for _, c := range []struct {
		name    string
		callers int
		call    func(*blockIndex) error
	}{
		{"extend", 8, func(x *blockIndex) error { x.extend(top); return nil }},
		{"answer", 8, func(x *blockIndex) error { _, err := answerAll(x, 0, top-1, false); return err }},
		{"answer with its head", 6, func(x *blockIndex) error { _, err := answerAll(x, 0, top-1, true); return err }},
	} {
		t.Run(c.name, func(t *testing.T) {
			store := &countingBlocks{fakeBlocks: newFakeBlocks(map[int64]int{3: 1, 17: 2, 30: 1}, top), callers: c.callers,
				started: &atomic.Int32{}, loads: make([]atomic.Int32, top+2)}
			x := newBlockIndex(DefaultBlocksConfig(), store, limit.New(16, 4))
			errs := make(chan error, c.callers)
			for range c.callers {
				go func() {
					store.started.Add(1)
					errs <- c.call(x)
				}()
			}
			for range c.callers {
				if err := <-errs; err != nil {
					t.Fatal(err)
				}
			}
			for h := int64(1); h <= top; h++ {
				if n := store.loads[h].Load(); n != 1 {
					t.Fatalf("height %d scanned %d times", h, n)
				}
			}
			if !slices.Equal(indexed(x), []int64{3, 17, 30}) || x.scanned != top {
				t.Fatalf("index %v up to %d", indexed(x), x.scanned)
			}
		})
	}
}

func TestBlocksConfigRequests(t *testing.T) {
	for _, c := range []struct {
		name             string
		total, perSource int
		want             bool
	}{
		{"defaults", 16, 1, true},
		{"one", 1, 1, true},
		{"per source as large as the total", 8, 8, true},
		{"per source above the total", 4, 5, false},
		{"no requests", 0, 0, false},
		{"no requests per source", 16, 0, false},
		{"as many as the connections", 64, 4, false},
		{"below the connections", 63, 4, true},
		{"too many", 1<<12 + 1, 4, false},
	} {
		cfg := DefaultBlocksConfig()
		if c.name == "defaults" && (cfg.MaxRequests != c.total || cfg.SourceRequests != c.perSource) {
			t.Fatalf("defaults %d %d", cfg.MaxRequests, cfg.SourceRequests)
		}
		cfg.MaxRequests, cfg.SourceRequests = c.total, c.perSource
		conns := 64
		if c.name == "too many" {
			conns = 1 << 13
		}
		if err := cfg.Validate(conns); (err == nil) != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
