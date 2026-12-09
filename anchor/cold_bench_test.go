package anchor

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/codec"
)

const (
	coldEmpty   = 10
	coldTxBytes = 224
)

var coldPacking = []int{1, 1, 1, 1, 2, 1, 3, 1, 1, 8}

func coldRandom(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func coldCommit(h int64, t time.Time, addrs [][]byte) *types.Commit {
	c := &types.Commit{Height: h, BlockID: types.BlockID{Hash: coldRandom(32), PartSetHeader: types.PartSetHeader{Total: 1, Hash: coldRandom(32)}}}
	for i := range addrs {
		c.Signatures = append(c.Signatures, types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: addrs[i],
			Timestamp: t.Add(time.Duration(i) * time.Millisecond), Signature: coldRandom(64)})
	}
	return c
}

type noSyncDB struct{ dbm.DB }

func (d noSyncDB) NewBatch() dbm.Batch { return noSyncBatch{d.DB.NewBatch()} }

func (d noSyncDB) SetSync(k, v []byte) error { return d.DB.Set(k, v) }

type noSyncBatch struct{ dbm.Batch }

func (b noSyncBatch) WriteSync() error { return b.Batch.Write() }

func coldStore(b *testing.B, ops int) (*store.BlockStore, int) {
	db, err := dbm.NewDB("blockstore", dbm.GoLevelDBBackend, b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { db.Close() })
	bs := store.NewBlockStore(noSyncDB{db})
	addrs := make([][]byte, 4)
	for i := range addrs {
		addrs[i] = coldRandom(20)
	}
	at := time.Unix(1_800_000_000, 0).UTC()
	h := int64(0)
	var last *types.Commit
	opBlocks := 0
	save := func(txs []types.Tx) {
		h++
		at = at.Add(300 * time.Millisecond)
		lc := last
		if lc == nil {
			lc = &types.Commit{}
		}
		blk := types.MakeBlock(h, txs, lc, nil)
		blk.ChainID, blk.Time, blk.ProposerAddress = "writ-cold", at, addrs[0]
		blk.ValidatorsHash, blk.NextValidatorsHash, blk.ConsensusHash = coldRandom(32), coldRandom(32), coldRandom(32)
		blk.AppHash, blk.LastResultsHash = coldRandom(32), coldRandom(32)
		parts, err := blk.MakePartSet(types.BlockPartSizeBytes)
		if err != nil {
			b.Fatal(err)
		}
		seen := coldCommit(h, at.Add(time.Second), addrs)
		bs.SaveBlock(blk, parts, seen)
		last = seen
	}
	for i, k := 0, 0; i < ops; k++ {
		n := min(coldPacking[k%len(coldPacking)], ops-i)
		i += n
		for range coldEmpty {
			save(nil)
		}
		txs := make([]types.Tx, n)
		for j := range txs {
			txs[j] = coldRandom(coldTxBytes/2 + int(coldRandom(1)[0])%coldTxBytes)
		}
		save(txs)
		opBlocks++
	}
	for range coldEmpty + 1 {
		save(nil)
	}
	return bs, opBlocks
}

func coldFetch(b *testing.B, x *blockIndex, top int64) (int, int) {
	pages, total := 0, 0
	for from := int64(0); from < top; {
		q := codec.AppendArray(nil, 3)
		q = codec.AppendBool(codec.AppendUint(codec.AppendUint(q, uint64(from)), uint64(top)), false)
		w := httptest.NewRecorder()
		x.serve(w, httptest.NewRequest(http.MethodPost, "/blocks", bytes.NewReader(q)))
		if w.Code != http.StatusOK {
			b.Fatalf("status %d", w.Code)
		}
		body := w.Body.Bytes()
		d := codec.NewDecoder(body)
		if d.ArrayOf(2) != nil {
			b.Fatal("bad answer")
		}
		last, err := d.Uint()
		if err != nil || int64(last) <= from {
			b.Fatal("no progress")
		}
		from, pages, total = int64(last), pages+1, total+len(body)
	}
	return pages, total
}

func BenchmarkColdServe(b *testing.B) {
	for _, ops := range []int{1000, 10_000, 100_000} {
		b.Run(fmt.Sprintf("ops=%d", ops), func(b *testing.B) {
			t0 := time.Now()
			bs, opBlocks := coldStore(b, ops)
			b.Logf("stored %d blocks, %d with operations, in %v", bs.Height(), opBlocks, time.Since(t0))
			x := newBlockIndex(DefaultBlocksConfig(), bs, limit.New(16, 4))
			x.extend(bs.Height())
			var pages, total int
			b.ResetTimer()
			for b.Loop() {
				pages, total = coldFetch(b, x, bs.Height())
			}
			b.ReportMetric(float64(pages), "pages")
			b.ReportMetric(float64(total)/1e6, "MB")
			b.ReportMetric(float64(opBlocks), "opblocks")
		})
	}
}
