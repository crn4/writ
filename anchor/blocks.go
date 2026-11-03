package anchor

import (
	"errors"
	"io"
	"net/http"
	"sort"
	"sync"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/codec"
)

const maxBlocksQuery = 32

var (
	ErrRange     = errors.New("anchor: the range is empty or reversed")
	ErrBelowBase = errors.New("anchor: the range starts below this anchor's oldest block")
	ErrAhead     = errors.New("anchor: the range ends above this anchor's head")
)

type BlocksConfig struct {
	MaxBlocks int `json:"max_blocks"`
	MaxBytes  int `json:"max_bytes"`
}

func DefaultBlocksConfig() BlocksConfig {
	return BlocksConfig{MaxBlocks: 512, MaxBytes: 4 << 20}
}

func (c *BlocksConfig) Validate() error {
	if c.MaxBlocks < 1 || c.MaxBlocks > 1<<12 || c.MaxBytes < 1<<16 || c.MaxBytes > 1<<28 {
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

type blockIndex struct {
	cfg     BlocksConfig
	store   blockStore
	mu      sync.Mutex
	scanned int64
	heights []int64
}

func newBlockIndex(cfg BlocksConfig, store blockStore) *blockIndex {
	return &blockIndex{cfg: cfg, store: store}
}

func (x *blockIndex) extend(top int64) {
	x.mu.Lock()
	from := x.scanned
	x.mu.Unlock()
	if base := x.store.Base(); from < base-1 {
		from = base - 1
	}
	var found []int64
	upto := from
	for h := from + 1; h <= top; h++ {
		m := x.store.LoadBlockMeta(h)
		if m == nil {
			break
		}
		if m.NumTxs > 0 {
			found = append(found, h)
		}
		upto = h
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if from < x.scanned || upto <= x.scanned {
		return
	}
	if from > x.scanned {
		x.heights = x.heights[:0]
	}
	x.heights, x.scanned = append(x.heights, found...), upto
}

func (x *blockIndex) answer(from, to int64) ([]byte, error) {
	if from < 0 || to <= from {
		return nil, ErrRange
	}
	top := x.store.Height()
	if to > top {
		return nil, ErrAhead
	}
	if from+1 < x.store.Base() {
		return nil, ErrBelowBase
	}
	x.extend(top)
	x.mu.Lock()
	i := sort.Search(len(x.heights), func(i int) bool { return x.heights[i] > from })
	var picked []int64
	for ; i < len(x.heights) && x.heights[i] <= to && len(picked) < x.cfg.MaxBlocks; i++ {
		picked = append(picked, x.heights[i])
	}
	x.mu.Unlock()
	var body []byte
	n, last := 0, from
	for _, h := range picked {
		rec, err := x.record(h, top)
		if err != nil {
			return nil, err
		}
		if n > 0 && len(body)+len(rec) > x.cfg.MaxBytes {
			break
		}
		body, n, last = append(body, rec...), n+1, h
	}
	if n == len(picked) && n < x.cfg.MaxBlocks {
		last = to
	}
	out := codec.AppendArray(make([]byte, 0, len(body)+32), 2)
	out = codec.AppendUint(out, uint64(last))
	out = codec.AppendArray(out, uint64(n))
	return append(out, body...), nil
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
	hp := b.Header.ToProto()
	header, err := hp.Marshal()
	if err != nil {
		return nil, err
	}
	commit, err := c.ToProto().Marshal()
	if err != nil {
		return nil, err
	}
	out := codec.AppendArray(nil, 4)
	out = codec.AppendUint(out, uint64(h))
	out = codec.AppendBytes(out, header)
	out = codec.AppendBytes(out, commit)
	out = codec.AppendArray(out, uint64(len(b.Txs)))
	for _, tx := range b.Txs {
		out = codec.AppendBytes(out, tx)
	}
	return out, nil
}

func (x *blockIndex) serve(w http.ResponseWriter, req *http.Request) {
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBlocksQuery+1))
	if err != nil || len(body) > maxBlocksQuery {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	d := codec.NewDecoder(body)
	from, to, err := blocksQuery(&d)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	res, err := x.answer(int64(from), int64(to))
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/cbor")
		w.Write(res)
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

func blocksQuery(d *codec.Decoder) (uint64, uint64, error) {
	if err := d.ArrayOf(2); err != nil {
		return 0, 0, err
	}
	from, err := d.Uint()
	if err != nil {
		return 0, 0, err
	}
	to, err := d.Uint()
	if err != nil {
		return 0, 0, err
	}
	if from > 1<<62 || to > 1<<62 {
		return 0, 0, ErrRange
	}
	return from, to, d.Done()
}
