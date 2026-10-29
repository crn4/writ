package follow

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/cometbft/cometbft/light"
	lighthttp "github.com/cometbft/cometbft/light/provider/http"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

const start = 1_800_000_000

var ctx = context.Background()

func pub(seed string) op.PubKey {
	s := sha256.Sum256([]byte(seed))
	return op.PubKey{Alg: sig.Ed25519, Bytes: ed25519.NewKeyFromSeed(s[:]).Public().(ed25519.PublicKey)}
}

func testGenesis() genesis.Genesis {
	return genesis.Genesis{ChainID: "writ-test", Time: start, Params: params.Default(), Threshold: 1,
		RootKeys: []genesis.Key{genesis.KeyOf(pub("root"))},
		Anchors:  []genesis.Anchor{{Validator: hex.EncodeToString(make([]byte, 32)), Freshness: genesis.KeyOf(pub("fresh"))}}}
}

func openLedger(t testing.TB) *ledger.Ledger {
	t.Helper()
	dir := t.TempDir()
	g := testGenesis()
	if err := ledger.Init(dir, &g); err != nil {
		t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

type chain struct {
	blocks []*types.Block
	final  [32]byte
}

func makeChain(t testing.TB, n int, wrong ...int) *chain {
	t.Helper()
	ref := openLedger(t)
	c := &chain{blocks: []*types.Block{nil}}
	var last types.BlockID
	for h := 1; h <= n; h++ {
		var txs []types.Tx
		if h%2 == 0 {
			txs = []types.Tx{[]byte("not an operation"), {byte(h)}}
		}
		hash := ref.State().AppHash()
		if slices.Contains(wrong, h) {
			hash = [32]byte{}
		}
		commit := &types.Commit{Height: int64(h - 1), BlockID: last, Signatures: []types.CommitSig{types.NewCommitSigAbsent()}}
		if h == 1 {
			commit = &types.Commit{}
		}
		b := types.MakeBlock(int64(h), txs, commit, nil)
		b.ChainID, b.Time, b.AppHash, b.LastBlockID = "writ-test", time.Unix(start+int64(h), 0), hash[:], last
		b.ValidatorsHash, b.NextValidatorsHash, b.ProposerAddress = make([]byte, 32), make([]byte, 32), make([]byte, 20)
		raw := make([][]byte, len(txs))
		for i := range txs {
			raw[i] = txs[i]
		}
		if _, err := ref.Block(raw, start+uint64(h)); err != nil {
			t.Fatal(err)
		}
		if err := b.ValidateBasic(); err != nil {
			t.Fatalf("block %d: %v", h, err)
		}
		last = types.BlockID{Hash: b.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: make([]byte, 32)}}
		c.blocks = append(c.blocks, b)
	}
	c.final = ref.State().AppHash()
	return c
}

func (c *chain) Latest(context.Context, time.Time) (*types.LightBlock, error) {
	top := c.blocks[len(c.blocks)-1]
	if top == nil {
		return nil, errors.New("no blocks")
	}
	h := top.Header
	return &types.LightBlock{SignedHeader: &types.SignedHeader{Header: &h}}, nil
}

type source struct {
	c          *chain
	edit       func(*types.Block) *types.Block
	editHeader func(*types.Header)
	failAt     int64
	calls      int
}

func (s *source) Header(_ context.Context, h int64) (*types.Header, error) {
	s.calls++
	if h < 1 || h >= int64(len(s.c.blocks)) {
		return nil, errors.New("no such header")
	}
	if h == s.failAt {
		s.failAt = 0
		return nil, errors.New("unreachable")
	}
	hdr := s.c.blocks[h].Header
	if s.editHeader != nil {
		s.editHeader(&hdr)
	}
	return &hdr, nil
}

func (s *source) Block(_ context.Context, h int64) (*types.Block, error) {
	s.calls++
	if h < 1 || h >= int64(len(s.c.blocks)) {
		return nil, errors.New("no such block")
	}
	pb, err := s.c.blocks[h].ToProto()
	if err != nil {
		return nil, err
	}
	b, err := types.BlockFromProto(pb)
	if err != nil {
		return nil, err
	}
	if s.edit != nil {
		return s.edit(b), nil
	}
	return b, nil
}

func run(t *testing.T, f *Follower) error {
	t.Helper()
	for {
		ok, err := f.Step(ctx)
		if err != nil || !ok {
			return err
		}
	}
}

func TestFollowsVerifiedBlocks(t *testing.T) {
	c := makeChain(t, 6)
	l := openLedger(t)
	if err := run(t, New(l, c, []Source{&source{c: c}}, time.Now)); err != nil {
		t.Fatal(err)
	}
	if l.Height() != 6 || l.State().AppHash() != c.final {
		t.Fatalf("height %d", l.Height())
	}
}

func TestRefusesAlteredBlocks(t *testing.T) {
	c := makeChain(t, 4)
	altered := func(b *types.Block) *types.Block {
		if b.Height == 2 {
			b.Data.Txs[0] = []byte("forged")
		}
		return b
	}
	rebuilt := func(b *types.Block) *types.Block {
		if b.Height != 2 {
			return b
		}
		nb := types.MakeBlock(b.Height, types.Txs{[]byte("forged")}, b.LastCommit, nil)
		nb.Header = b.Header
		nb.DataHash = nb.Data.Hash()
		return nb
	}
	for _, c2 := range []struct {
		name string
		edit func(*types.Block) *types.Block
	}{{"altered", altered}, {"rebuilt", rebuilt}} {
		t.Run(c2.name, func(t *testing.T) {
			l := openLedger(t)
			bad := &source{c: c, edit: c2.edit}
			if err := run(t, New(l, c, []Source{bad}, time.Now)); !errors.Is(err, ErrBlock) || l.Height() != 1 {
				t.Fatalf("a lying source: %v at %d", err, l.Height())
			}
			good := &source{c: c}
			if err := run(t, New(l, c, []Source{bad, good}, time.Now)); err != nil || l.Height() != 4 {
				t.Fatalf("with an honest source: %v at %d", err, l.Height())
			}
			if good.calls == 0 {
				t.Fatal("the honest source was never asked")
			}
		})
	}
}

func TestStopsOnDivergence(t *testing.T) {
	c := makeChain(t, 4, 3)
	l := openLedger(t)
	if err := run(t, New(l, c, []Source{&source{c: c}}, time.Now)); !errors.Is(err, ErrDiverged) {
		t.Fatalf("a header whose AppHash the fold does not reach: %v", err)
	}
	if l.Height() > 2 {
		t.Fatalf("applied past the divergence: %d", l.Height())
	}
}

func TestAppliesUpToTheHead(t *testing.T) {
	c := makeChain(t, 1)
	l := openLedger(t)
	f := New(l, c, []Source{&source{c: c}}, time.Now)
	if ok, err := f.Step(ctx); !ok || err != nil || l.Height() != 1 {
		t.Fatalf("the head block: %v %v", ok, err)
	}
	if ok, err := f.Step(ctx); ok || err != nil {
		t.Fatalf("past the head: %v %v", ok, err)
	}
}

func TestRefusesAnotherGenesis(t *testing.T) {
	c := makeChain(t, 3, 1)
	l := openLedger(t)
	if err := run(t, New(l, c, []Source{&source{c: c}}, time.Now)); !errors.Is(err, ErrDiverged) || l.Height() != 0 {
		t.Fatalf("a first header whose AppHash is not the genesis state: %v at %d", err, l.Height())
	}
}

func TestRefusesHeadersOffTheChain(t *testing.T) {
	c := makeChain(t, 5)
	for _, edit := range []func(*types.Header){
		func(h *types.Header) {
			if h.Height == 2 {
				h.AppHash = make([]byte, 32)
			}
		},
		func(h *types.Header) {
			if h.Height == 3 {
				h.Time = h.Time.Add(time.Hour)
			}
		},
	} {
		l := openLedger(t)
		bad := &source{c: c, editHeader: edit}
		if err := run(t, New(l, c, []Source{bad}, time.Now)); !errors.Is(err, ErrBlock) || l.Height() != 0 {
			t.Fatalf("a header off the hash chain: %v at %d", err, l.Height())
		}
		if err := run(t, New(l, c, []Source{bad, &source{c: c}}, time.Now)); err != nil || l.Height() != 5 {
			t.Fatalf("with an honest source: %v at %d", err, l.Height())
		}
	}
}

func TestCatchesUpInOneWalk(t *testing.T) {
	c := makeChain(t, 40)
	l := openLedger(t)
	s := &source{c: c}
	f := New(l, c, []Source{s}, time.Now)
	if err := run(t, f); err != nil || l.Height() != 40 || l.State().AppHash() != c.final {
		t.Fatalf("catch-up: %v at %d", err, l.Height())
	}
	if s.calls != 39+40 {
		t.Fatalf("%d calls for 39 headers and 40 blocks", s.calls)
	}
}

func TestFatal(t *testing.T) {
	for _, c := range []struct {
		err   error
		fatal bool
	}{
		{ErrDiverged, true},
		{fmt.Errorf("%w: %w", ErrDiverged, ledger.ErrLog), true},
		{ledger.ErrBroken, true},
		{light.ErrLightClientAttack, true},
		{fmt.Errorf("verify: %w", light.ErrOldHeaderExpired{At: time.Unix(1, 0), Now: time.Unix(2, 0)}), true},
		{ErrBlock, false},
		{context.DeadlineExceeded, false},
		{light.ErrNoWitnesses, false},
	} {
		if Fatal(c.err) != c.fatal {
			t.Errorf("%v: fatal %v", c.err, !c.fatal)
		}
	}
}

func TestWalkResumes(t *testing.T) {
	c := makeChain(t, 30)
	l := openLedger(t)
	s := &source{c: c, failAt: 10}
	f := New(l, c, []Source{s}, time.Now)
	if err := run(t, f); !errors.Is(err, ErrBlock) || l.Height() != 0 {
		t.Fatalf("a failed header: %v at %d", err, l.Height())
	}
	if err := run(t, f); err != nil || l.Height() != 30 || l.State().AppHash() != c.final {
		t.Fatalf("resumed: %v at %d", err, l.Height())
	}
	if s.calls != 29+1+30 {
		t.Fatalf("%d calls: the walk started over", s.calls)
	}
}

func TestSlowAnchorFailsFast(t *testing.T) {
	release := make(chan struct{})
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer s.Close()
	defer close(release)
	if _, err := NewRPC(s.URL, time.Second, 1<<20, nil, nil); err == nil {
		t.Fatal("an RPC client without TLS")
	}
	c, err := NewRPC(s.URL, 200*time.Millisecond, 1<<20, &tls.Config{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := lighthttp.NewWithClient("writ-test", c.c)
	start := time.Now()
	if _, err := p.LightBlock(context.Background(), 5); err == nil {
		t.Fatal("a silent anchor answered")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a silent anchor held the light client for %v", d)
	}
}
