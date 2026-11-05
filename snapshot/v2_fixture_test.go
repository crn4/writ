package snapshot

import (
	"crypto/sha256"
	"sync"
	"testing"

	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/state"
)

type fixture struct {
	state   *state.State
	head    Head
	meta    Meta
	chunks  [][]byte
	control Control
	entries []Entry
}

var (
	fixtures   = map[int]*fixture{}
	fixturesMu sync.Mutex
)

const fixtureChainID = "writ-load"

func testAnchors(t testing.TB, names ...string) op.Anchors {
	t.Helper()
	items := make([]op.Anchor, len(names))
	for i, n := range names {
		items[i] = op.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Freshness: opgen.NewEd25519(n).Pub}
	}
	a, err := op.NewAnchors(items...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func testRecord(t testing.TB, number, height uint64, chainID string) *regen.Record {
	t.Helper()
	return &regen.Record{Number: number, ChainID: []byte(chainID), AppVersion: 1, Anchors: testAnchors(t, "regen/anchor"),
		Height: height, AppHash: [sha256.Size]byte{byte(number)}, GenesisTime: opgen.Start}
}

func testGenesis() ([]byte, [sha256.Size]byte) {
	g := []byte(`{"chain_id":"writ-origin","genesis_time":"2027-01-15T08:00:00Z"}`)
	return g, sha256.Sum256(g)
}

func loadFixture(t testing.TB, ops int) *fixture {
	t.Helper()
	fixturesMu.Lock()
	defer fixturesMu.Unlock()
	if f := fixtures[ops]; f != nil {
		return f
	}
	f := &fixture{}
	var control []Entry
	st, err := opgen.Load(opgen.LoadConfig{Seed: 7, Mode: opgen.Growth, Nodes: 200, Ops: ops, BlockOps: 20}, func(b *opgen.Block) error {
		for _, tx := range b.Txs {
			e := Entry{Height: b.Height, Time: b.Time, Tx: tx}
			f.entries = append(f.entries, e)
			if len(control) < 3 && b.Height > 2 {
				control = append(control, e)
			}
		}
		f.head.Height, f.head.Time = b.Height, b.Time
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	f.state = st.State
	f.head.ChainID = []byte(fixtureChainID)
	f.head.Regenesis = 1
	f.head.AppHash = f.state.Commit()
	f.head.AnchorsPrev = testAnchors(t, "a1", "a2", "a3")
	var tk Taker
	f.meta = tk.Meta(f.state, 6)
	f.chunks = make([][]byte, f.meta.Chunks())
	for i := range f.chunks {
		f.chunks[i] = AppendChunk(nil, f.state, &f.meta, i)
	}
	g, gh := testGenesis()
	f.control = Control{GenesisHash: gh, Genesis: g, Regenesis: []RegenEntry{{Height: 1, Record: testRecord(t, 1, 1, fixtureChainID)}}, Ops: control}
	fixtures[ops] = f
	return f
}

func (f *fixture) pages(t testing.TB, p *Params) [][]byte {
	t.Helper()
	w := NewPageWriter(p, f.head.Bounds())
	for _, e := range f.entries {
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	return w.Pages()
}

func (f *fixture) file(t testing.TB, p *Params) FileV2 {
	t.Helper()
	file, err := NewFileV2(f.head, f.meta, f.chunks, f.control, f.pages(t, p), p)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func smallParams() Params {
	p := DefaultParams()
	p.PageBytes = 1 << 16
	return p
}
