package anchor

import (
	"errors"
	"net/http"
	"net/netip"
	"sort"
	"sync"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/codec"
)

const maxBlocksQuery = 32

var (
	ErrRange     = errors.New("anchor: the range is empty or reversed")
	ErrBelowBase = errors.New("anchor: the range starts below this anchor's oldest block")
	ErrAhead     = errors.New("anchor: the range ends above this anchor's head")
	ErrPagesBusy = errors.New("anchor: every download place is taken")
)

type BlocksConfig struct {
	MaxBlocks      int `json:"max_blocks"`
	MaxBytes       int `json:"max_bytes"`
	LightBytes     int `json:"light_bytes"`
	MaxRequests    int `json:"max_requests"`
	SourceRequests int `json:"max_requests_per_source"`
}

func DefaultBlocksConfig() BlocksConfig {
	return BlocksConfig{MaxBlocks: 512, MaxBytes: 4 << 20, LightBytes: 256 << 10, MaxRequests: 16, SourceRequests: 1}
}

func (c *BlocksConfig) Validate(serviceConns int) error {
	if c.MaxBlocks < 1 || c.MaxBlocks > 1<<12 || c.MaxBytes < 1<<16 || c.MaxBytes > 1<<28 || c.LightBytes < 4<<10 || c.LightBytes > c.MaxBytes || c.SourceRequests < 1 || c.SourceRequests > c.MaxRequests || c.MaxRequests >= serviceConns || c.MaxRequests > 1<<12 {
		return ErrConfig
	}
	return nil
}

type blockStore interface {
	Base() int64
	Height() int64
	LoadBlockMeta(height int64) *types.BlockMeta
	LoadBlock(height int64) *types.Block
	LoadBlockCommit(height int64) *types.Commit
	LoadSeenCommit(height int64) *types.Commit
}

type sized struct {
	height int64
	size   int
}

type sizer struct {
	heavy       *limit.Sources
	light, full int
}

func (z *sizer) take(src netip.Addr, first, total int) (budget int, took, ok bool) {
	switch {
	case total <= z.light:
		return z.light, false, true
	case z.heavy.Take(src):
		return z.full, true, true
	case first <= z.light:
		return z.light, false, true
	}
	return 0, false, false
}

type blockIndex struct {
	cfg     BlocksConfig
	store   blockStore
	sizer   sizer
	scan    sync.Mutex
	mu      sync.Mutex
	scanned int64
	blocks  []sized
}

func newBlockIndex(cfg BlocksConfig, store blockStore, heavy *limit.Sources) *blockIndex {
	return &blockIndex{cfg: cfg, store: store, sizer: sizer{heavy: heavy, light: cfg.LightBytes, full: cfg.MaxBytes}}
}

func (x *blockIndex) extend(top int64) {
	x.scan.Lock()
	defer x.scan.Unlock()
	x.mu.Lock()
	from := x.scanned
	x.mu.Unlock()
	if base := x.store.Base(); from < base-1 {
		from = base - 1
	}
	var found []sized
	upto := from
	for h := from + 1; h <= top; h++ {
		m := x.store.LoadBlockMeta(h)
		if m == nil {
			break
		}
		if m.NumTxs > 0 {
			found = append(found, sized{h, m.BlockSize})
		}
		upto = h
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if from < x.scanned || upto <= x.scanned {
		return
	}
	if from > x.scanned {
		x.blocks = x.blocks[:0]
	}
	x.blocks, x.scanned = append(x.blocks, found...), upto
}

func (x *blockIndex) pick(from, to int64, withTo bool) ([]sized, int64, error) {
	if from < 0 || to <= from {
		return nil, 0, ErrRange
	}
	if from+1 < x.store.Base() {
		return nil, 0, ErrBelowBase
	}
	top := x.store.Height()
	if to > top {
		return nil, 0, ErrAhead
	}
	x.extend(top)
	x.mu.Lock()
	i := sort.Search(len(x.blocks), func(i int) bool { return x.blocks[i].height > from })
	var picked []sized
	for ; i < len(x.blocks) && x.blocks[i].height <= to && len(picked) < x.cfg.MaxBlocks; i++ {
		picked = append(picked, x.blocks[i])
	}
	x.mu.Unlock()
	if withTo && len(picked) < x.cfg.MaxBlocks && (len(picked) == 0 || picked[len(picked)-1].height != to) {
		picked = append(picked, sized{height: to})
	}
	return picked, top, nil
}

func (x *blockIndex) page(picked []sized, from, to, top int64, budget int) ([]byte, error) {
	var body []byte
	n, last := 0, from
	for _, b := range picked {
		if n > 0 && len(body)+b.size > budget {
			break
		}
		rec, err := x.record(b.height, top)
		if err != nil {
			return nil, err
		}
		if n > 0 && len(body)+len(rec) > budget {
			break
		}
		body, n, last = append(body, rec...), n+1, b.height
	}
	if n == len(picked) && n < x.cfg.MaxBlocks {
		last = to
	}
	out := codec.AppendArray(make([]byte, 0, len(body)+32), 2)
	out = codec.AppendUint(out, uint64(last))
	out = codec.AppendArray(out, uint64(n))
	return append(out, body...), nil
}

func (x *blockIndex) sizes(picked []sized) (first, total int) {
	for i, b := range picked {
		if i == 0 {
			first = b.size
		}
		if total += b.size; total > x.sizer.light {
			break
		}
	}
	return first, total
}

func (x *blockIndex) record(h, top int64) ([]byte, error) {
	b := x.store.LoadBlock(h)
	c := x.store.LoadBlockCommit(h)
	if h == top {
		c = x.store.LoadSeenCommit(h)
	}
	if b == nil || c == nil {
		return nil, ErrBelowBase
	}
	return cmtblock.AppendRecord(nil, &b.Header, c, b.Txs)
}

func (x *blockIndex) serve(w http.ResponseWriter, req *http.Request) {
	body, err := limit.Bytes(req, maxBlocksQuery)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	d := codec.NewDecoder(body)
	from, to, withTo, err := blocksQuery(&d)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	src := limit.Source(req)
	picked, top, err := x.pick(int64(from), int64(to), withTo)
	var res []byte
	if err == nil {
		first, total := x.sizes(picked)
		budget, took, ok := x.sizer.take(src, first, total)
		if took {
			defer x.sizer.heavy.Release(src)
		}
		err = ErrPagesBusy
		if ok {
			res, err = x.page(picked, int64(from), int64(to), top, budget)
		}
	}
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/cbor")
		w.Write(res)
	case errors.Is(err, ErrPagesBusy):
		http.Error(w, "busy", http.StatusTooManyRequests)
	case errors.Is(err, ErrRange):
		http.Error(w, err.Error(), http.StatusBadRequest)
	case errors.Is(err, ErrBelowBase):
		http.Error(w, err.Error(), http.StatusGone)
	case errors.Is(err, ErrAhead):
		http.Error(w, err.Error(), http.StatusNotFound)
	default:
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}

func blocksQuery(d *codec.Decoder) (uint64, uint64, bool, error) {
	if err := d.ArrayOf(3); err != nil {
		return 0, 0, false, err
	}
	from, err := d.Uint()
	if err != nil {
		return 0, 0, false, err
	}
	to, err := d.Uint()
	if err != nil {
		return 0, 0, false, err
	}
	withTo, err := d.Bool()
	if err != nil {
		return 0, 0, false, err
	}
	if from > 1<<62 || to > 1<<62 {
		return 0, 0, false, ErrRange
	}
	return from, to, withTo, d.Done()
}
