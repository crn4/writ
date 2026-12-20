package anchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	cmtcfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/snapstart"
)

func joinFixture(t *testing.T) (*types.GenesisDoc, int64, [2][32]byte, [2]*types.Block, [3]*types.ValidatorSet) {
	t.Helper()
	doc := &types.GenesisDoc{ChainID: "join", ConsensusParams: types.DefaultConsensusParams()}
	set := func(n int) (*types.ValidatorSet, []types.PrivValidator) {
		pvs := make([]types.PrivValidator, n)
		vals := make([]*types.Validator, n)
		for i := range n {
			k := ed25519.GenPrivKeyFromSecret([]byte{byte(i), byte(n)})
			pvs[i], vals[i] = types.NewMockPVWithParams(k, false, false), types.NewValidator(k.PubKey(), 10)
		}
		vs := types.NewValidatorSet(vals)
		ordered := make([]types.PrivValidator, n)
		for i, v := range vs.Validators {
			for _, pv := range pvs {
				if pk, _ := pv.GetPubKey(); bytes.Equal(pk.Address(), v.Address) {
					ordered[i] = pv
				}
			}
		}
		return vs, ordered
	}
	const h = 40
	s0, pvs := set(4)
	s1, _ := set(3)
	s2, _ := set(4)
	sets := [3]*types.ValidatorSet{s0, s1, s2}
	b0 := &types.Block{Header: types.Header{ChainID: doc.ChainID, Height: h, Time: time.Unix(1_800_000_000, 0), ValidatorsHash: sets[0].Hash(), NextValidatorsHash: sets[1].Hash(),
		ConsensusHash: doc.ConsensusParams.Hash(), ProposerAddress: sets[0].GetProposer().Address}, LastCommit: &types.Commit{Height: h - 1}}
	b0.Version.App = doc.ConsensusParams.Version.App
	id := types.BlockID{Hash: b0.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: b0.Hash()}}
	ext, err := types.MakeExtCommit(id, h, 0, types.NewVoteSet(doc.ChainID, h, 0, cmtproto.PrecommitType, sets[0]), pvs, time.Unix(1_800_000_001, 0), false)
	if err != nil {
		t.Fatal(err)
	}
	b1 := &types.Block{Header: types.Header{ChainID: doc.ChainID, Height: h + 1, Time: time.Unix(1_800_000_001, 0), ValidatorsHash: sets[1].Hash(), NextValidatorsHash: sets[2].Hash(),
		ConsensusHash: doc.ConsensusParams.Hash(), ProposerAddress: sets[1].GetProposer().Address, AppHash: []byte("app"), LastBlockID: id}, LastCommit: ext.ToCommit()}
	b1.Version.App = doc.ConsensusParams.Version.App
	return doc, h, [2][32]byte{[32]byte(b0.Hash()), [32]byte(b1.Hash())}, [2]*types.Block{b0, b1}, sets
}

func TestCheckJoin(t *testing.T) {
	other := func(power ...int64) *types.ValidatorSet {
		vals := make([]*types.Validator, len(power))
		for i, p := range power {
			vals[i] = types.NewValidator(ed25519.GenPrivKeyFromSecret([]byte{9, byte(i)}).PubKey(), p)
		}
		return types.NewValidatorSet(vals)
	}
	for _, c := range []struct {
		name   string
		change func(doc *types.GenesisDoc, signed *[2][32]byte, blocks *[2]*types.Block, sets *[3]*types.ValidatorSet)
		ok     bool
	}{
		{"as signed", func(*types.GenesisDoc, *[2][32]byte, *[2]*types.Block, *[3]*types.ValidatorSet) {}, true},
		{"another block at H", func(_ *types.GenesisDoc, s *[2][32]byte, _ *[2]*types.Block, _ *[3]*types.ValidatorSet) { s[0][0] ^= 1 }, false},
		{"another block at H+1", func(_ *types.GenesisDoc, s *[2][32]byte, _ *[2]*types.Block, _ *[3]*types.ValidatorSet) { s[1][0] ^= 1 }, false},
		{"a block of another height", func(_ *types.GenesisDoc, _ *[2][32]byte, b *[2]*types.Block, _ *[3]*types.ValidatorSet) {
			b[0].Height++
		}, false},
		{"another set at H", func(_ *types.GenesisDoc, _ *[2][32]byte, _ *[2]*types.Block, s *[3]*types.ValidatorSet) {
			s[0] = other(10, 10)
		}, false},
		{"another power at H", func(_ *types.GenesisDoc, _ *[2][32]byte, _ *[2]*types.Block, s *[3]*types.ValidatorSet) {
			c := s[0].Copy()
			c.Validators[0].VotingPower++
			s[0] = c
		}, false},
		{"another set at H+1", func(_ *types.GenesisDoc, _ *[2][32]byte, _ *[2]*types.Block, s *[3]*types.ValidatorSet) {
			s[1] = other(10, 10, 10)
		}, false},
		{"another power at H+1, the same proposer", func(_ *types.GenesisDoc, _ *[2][32]byte, _ *[2]*types.Block, s *[3]*types.ValidatorSet) {
			c := s[1].Copy()
			for _, v := range c.Validators {
				if !bytes.Equal(v.Address, c.GetProposer().Address) {
					v.VotingPower++
					break
				}
			}
			s[1] = c
		}, false},
		{"another set at H+2", func(_ *types.GenesisDoc, _ *[2][32]byte, _ *[2]*types.Block, s *[3]*types.ValidatorSet) {
			s[2] = other(10, 10, 10, 10)
		}, false},
		{"another proposer at H+1, decided in a later round", func(_ *types.GenesisDoc, _ *[2][32]byte, _ *[2]*types.Block, s *[3]*types.ValidatorSet) {
			s[1] = s[1].CopyIncrementProposerPriority(1)
		}, true},
		{"other consensus params", func(d *types.GenesisDoc, _ *[2][32]byte, _ *[2]*types.Block, _ *[3]*types.ValidatorSet) {
			d.ConsensusParams.Block.MaxBytes++
		}, false},
		{"another application version", func(d *types.GenesisDoc, _ *[2][32]byte, _ *[2]*types.Block, _ *[3]*types.ValidatorSet) {
			d.ConsensusParams.Version.App++
		}, false},
		{"no commit of H", func(_ *types.GenesisDoc, _ *[2][32]byte, b *[2]*types.Block, _ *[3]*types.ValidatorSet) {
			b[1].LastCommit = nil
		}, false},
		{"a commit of another height", func(_ *types.GenesisDoc, _ *[2][32]byte, b *[2]*types.Block, _ *[3]*types.ValidatorSet) {
			b[1].LastCommit.Height++
		}, false},
		{"a bad signature past two thirds of the commit", func(_ *types.GenesisDoc, _ *[2][32]byte, b *[2]*types.Block, _ *[3]*types.ValidatorSet) {
			pc := b[1].LastCommit.ToProto()
			pc.Signatures[3].Signature[0] ^= 1
			c, err := types.CommitFromProto(pc)
			if err != nil {
				panic(err)
			}
			b[1].LastCommit = c
		}, false},
		{"another signature in the commit", func(_ *types.GenesisDoc, _ *[2][32]byte, b *[2]*types.Block, _ *[3]*types.ValidatorSet) {
			b[1].LastCommit.Signatures[0].Signature[0] ^= 1
		}, false},
		{"a commit the anchors of H did not sign", func(_ *types.GenesisDoc, s *[2][32]byte, b *[2]*types.Block, _ *[3]*types.ValidatorSet) {
			b[1].LastCommit.Signatures[0].Signature[0] ^= 1
			b[1].LastCommitHash = nil
			s[1] = [32]byte(b[1].Hash())
		}, false},
	} {
		doc, h, signed, blocks, sets := joinFixture(t)
		c.change(doc, &signed, &blocks, &sets)
		err := checkJoin(doc, h, signed, blocks, sets)
		if c.ok != (err == nil) || err != nil && !errors.Is(err, ErrJoinSets) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestJoinState(t *testing.T) {
	doc, h, _, blocks, sets := joinFixture(t)
	st := joinState(doc, h, blocks, sets)
	for _, c := range []struct {
		name string
		ok   bool
	}{
		{"last height", st.LastBlockHeight == h},
		{"initial height", st.InitialHeight == 1},
		{"last block", st.LastBlockID.Equals(blocks[1].LastBlockID)},
		{"last time", st.LastBlockTime.Equal(blocks[0].Time)},
		{"validator sets", st.LastValidators == sets[0] && st.Validators == sets[1] && st.NextValidators == sets[2]},
		{"set change", st.LastHeightValidatorsChanged == h+2 && st.LastHeightConsensusParamsChanged == h+1},
		{"app hash", string(st.AppHash) == "app"},
		{"versions", st.Version.Consensus == blocks[1].Version},
	} {
		if !c.ok {
			t.Errorf("%s: %+v", c.name, st)
		}
	}
}

func TestParseJoinTrust(t *testing.T) {
	hash := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	for _, c := range []struct {
		in string
		ok bool
	}{
		{"42:" + hash, true},
		{"2:" + hash, true},
		{"1:" + hash, false},
		{"0:" + hash, false},
		{"-3:" + hash, false},
		{"42", false},
		{"42:" + hash[2:], false},
		{"42:" + hash + "00", false},
		{"42:zz" + hash[2:], false},
		{"x:" + hash, false},
	} {
		got, err := ParseJoinTrust(c.in)
		if c.ok != (err == nil) {
			t.Errorf("%q: %v", c.in, err)
		}
		if c.ok && (got.Height < 2 || got.Hash[0] != 0x00 || got.Hash[31] != 0xff) {
			t.Errorf("%q: %+v", c.in, got)
		}
	}
}

func TestTrustedBlockPinned(t *testing.T) {
	trusted := [32]byte{1, 2, 3}
	for _, c := range []struct {
		name   string
		pin    *JoinTrust
		hashes [][]byte
		fork   int
	}{
		{"no pin", nil, [][]byte{{9}, {9}, {9}}, -1},
		{"the trusted block", &JoinTrust{Height: 3, Hash: trusted}, [][]byte{{9}, {9}, trusted[:], {9}}, -1},
		{"another block at the trusted height", &JoinTrust{Height: 3, Hash: trusted}, [][]byte{{9}, {9}, {7}}, 2},
		{"the trusted hash at another height", &JoinTrust{Height: 3, Hash: trusted}, [][]byte{trusted[:], {9}, trusted[:]}, -1},
	} {
		w := newNet(t, 1)
		w.app.pin = c.pin
		for i, hash := range c.hashes {
			w.time += 10
			at := time.Unix(int64(w.time), 0)
			_, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Time: at, Height: w.app.height + 1, Hash: hash})
			if i == c.fork {
				if !errors.Is(err, ErrTrustFork) {
					t.Fatalf("%s: block %d: %v", c.name, i+1, err)
				}
				select {
				case f := <-w.app.fatal:
					if !errors.Is(f, ErrTrustFork) {
						t.Fatalf("%s: fatal %v", c.name, f)
					}
				default:
					t.Fatalf("%s: the fork does not stop the anchor", c.name)
				}
				break
			}
			if err != nil {
				t.Fatalf("%s: block %d: %v", c.name, i+1, err)
			}
			if _, err := w.app.Commit(ctx, &abci.RequestCommit{}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestTrustPinFile(t *testing.T) {
	dir := t.TempDir()
	if p, err := loadTrust(dir); p != nil || err != nil {
		t.Fatalf("no file: %v %v", p, err)
	}
	for _, c := range []struct {
		body string
		ok   bool
	}{
		{`{"height":42,"hash":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}`, true},
		{`{"height":1,"hash":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}`, false},
		{`{"height":42,"hash":"0011"}`, false},
		{`not json`, false},
	} {
		if err := os.WriteFile(filepath.Join(dir, trustFile), []byte(c.body), 0o600); err != nil {
			t.Fatal(err)
		}
		p, err := loadTrust(dir)
		if c.ok != (err == nil && p != nil && p.Height == 42) {
			t.Errorf("%s: %+v %v", c.body, p, err)
		}
	}
}

func TestRearmOfflineSync(t *testing.T) {
	doc, h, _, blocks, sets := joinFixture(t)
	for _, c := range []struct {
		name   string
		state  bool
		blocks bool
		want   int64
	}{
		{"a fresh home", false, false, 0},
		{"started from a snapshot, no block yet", true, false, h},
		{"started from a snapshot, blocks synced", true, true, 0},
	} {
		cfg := cmtcfg.DefaultConfig()
		cfg.SetRoot(t.TempDir())
		sdb, err := cmtcfg.DefaultDBProvider(&cmtcfg.DBContext{ID: "state", Config: cfg})
		if err != nil {
			t.Fatal(err)
		}
		ss := sm.NewStore(sdb, sm.StoreOptions{})
		if c.state {
			if err := ss.Bootstrap(joinState(doc, h, blocks, sets)); err != nil {
				t.Fatal(err)
			}
		}
		sdb.Close()
		if c.blocks {
			bdb, err := cmtcfg.DefaultDBProvider(&cmtcfg.DBContext{ID: "blockstore", Config: cfg})
			if err != nil {
				t.Fatal(err)
			}
			b := blocks[0]
			ps, err := b.MakePartSet(types.BlockPartSizeBytes)
			if err != nil {
				t.Fatal(err)
			}
			store.NewBlockStore(bdb).SaveBlock(b, ps, blocks[1].LastCommit)
			bdb.Close()
		}
		if err := rearmOfflineSync(cfg); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		sdb, err = cmtcfg.DefaultDBProvider(&cmtcfg.DBContext{ID: "state", Config: cfg})
		if err != nil {
			t.Fatal(err)
		}
		got, _ := sm.NewStore(sdb, sm.StoreOptions{}).GetOfflineStateSyncHeight()
		sdb.Close()
		if got != c.want {
			t.Errorf("%s: offline height %d, want %d", c.name, got, c.want)
		}
	}
}

func TestOwnKeyAtTheTrustedBlock(t *testing.T) {
	for _, c := range []struct {
		name string
		own  func(w *testNet) []byte
		fail bool
	}{
		{"a new key", func(*testNet) []byte { return []byte("a key of no anchor") }, false},
		{"the key of an anchor of the set", func(w *testNet) []byte { v := validatorOf(&w.anchors[0]); return v[:] }, true},
	} {
		w := newNet(t, 1)
		w.app.own = c.own(w)
		w.app.pin = &JoinTrust{Height: w.app.height + 1}
		w.time += 10
		_, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Time: time.Unix(int64(w.time), 0), Height: w.app.height + 1, Hash: w.app.pin.Hash[:]})
		if c.fail != errors.Is(err, ErrJoinOwnKey) || !c.fail && err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		select {
		case f := <-w.app.fatal:
			if !c.fail || !errors.Is(f, ErrJoinOwnKey) {
				t.Fatalf("%s: fatal %v", c.name, f)
			}
		default:
			if c.fail {
				t.Fatalf("%s: the anchor keeps running", c.name)
			}
		}
	}
}

type throughFunc func(ctx context.Context, from, to int64) (snapstart.Page, error)

func (f throughFunc) Through(ctx context.Context, from, to int64) (snapstart.Page, error) {
	return f(ctx, from, to)
}

func TestTrustedBlockAtInit(t *testing.T) {
	h := block.Header{Block: block.Protocol, ChainID: []byte("join"), Height: 7, Time: block.Time{Seconds: 1_800_000_000}, Proposer: make([]byte, block.AddressSize), Validators: make([]byte, 32)}
	hash, ok := h.Hash()
	if !ok {
		t.Fatal("no hash")
	}
	page := func(last int64, hs ...block.Header) throughFunc {
		return func(context.Context, int64, int64) (snapstart.Page, error) {
			p := snapstart.Page{Last: last}
			for _, x := range hs {
				p.Blocks = append(p.Blocks, snapstart.Delivered{Header: x})
			}
			return p, nil
		}
	}
	other := h
	other.Time.Seconds++
	below := h
	below.Height--
	for _, c := range []struct {
		name string
		src  throughFunc
		want error
	}{
		{"the trusted block", page(7, h), nil},
		{"the head below it", page(6), ErrTrustAhead},
		{"a page ending below it", page(6, below), ErrTrustAhead},
		{"no block", page(7), ErrTrustAhead},
		{"another block there", page(7, other), ErrTrustHash},
		{"no answer", func(context.Context, int64, int64) (snapstart.Page, error) {
			return snapstart.Page{}, errors.New("down")
		}, ErrTrustAhead},
		{"the block is deleted", func(context.Context, int64, int64) (snapstart.Page, error) {
			return snapstart.Page{}, snapstart.ErrBelowBase
		}, ErrTrustGone},
	} {
		err := trusted(ctx, c.src, JoinTrust{Height: 7, Hash: hash})
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) || c.want != ErrTrustAhead && errors.Is(err, ErrTrustAhead) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestJoinedCountsTheAnchorsBesideTheSource(t *testing.T) {
	freshness := func(i int) op.KeyID {
		k := key(t, fmt.Sprintf("freshness %d", i))
		return pub(&k).ID()
	}
	for _, c := range []struct {
		name   string
		set    int
		source []op.KeyID
		want   int
	}{
		{"the source alone", 1, []op.KeyID{freshness(0)}, 0},
		{"the source and another anchor", 2, []op.KeyID{freshness(0)}, 1},
		{"the source second", 2, []op.KeyID{freshness(1)}, 1},
		{"a source that is no anchor", 2, []op.KeyID{freshness(5)}, 2},
		{"both anchors bound", 2, []op.KeyID{freshness(1), freshness(0)}, 0},
	} {
		s, err := newNet(t, c.set).g.State()
		if err != nil {
			t.Fatal(err)
		}
		if got := others(s, c.source); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

func TestOwnKeyAddedAtTheTrustedBlock(t *testing.T) {
	w := rules1Net(t, 1)
	b := addressed(t, "b", testEndpoint(2, 26660))
	v := validatorOf(&b.validator)
	w.app.own = v[:]
	w.app.pin = &JoinTrust{Height: w.app.height + 1}
	tx := w.anchorSetUntil(w.time+100, nil, []op.Anchor{b.op()}, 2, &b.freshness)
	w.time += 10
	at := time.Unix(int64(w.time), 0)
	prep, err := w.app.PrepareProposal(ctx, &abci.RequestPrepareProposal{Txs: [][]byte{tx}, MaxTxBytes: 1 << 20, Time: at, Height: w.app.height + 1})
	if err != nil || len(prep.Txs) != 1 {
		t.Fatalf("proposal: %v %d", err, len(prep.Txs))
	}
	if _, err := w.app.FinalizeBlock(ctx, &abci.RequestFinalizeBlock{Txs: prep.Txs, Time: at, Height: w.app.height + 1, Hash: w.app.pin.Hash[:]}); !errors.Is(err, ErrJoinOwnKey) {
		t.Fatalf("the trusted block adds this home's key: %v", err)
	}
}

func TestSameSet(t *testing.T) {
	_, _, _, _, sets := joinFixture(t)
	base := sets[1]
	for _, c := range []struct {
		name   string
		change func(*types.ValidatorSet) *types.ValidatorSet
		same   bool
	}{
		{"the same set", func(s *types.ValidatorSet) *types.ValidatorSet { return s.Copy() }, true},
		{"other priorities", func(s *types.ValidatorSet) *types.ValidatorSet { return s.CopyIncrementProposerPriority(1) }, false},
		{"another power", func(s *types.ValidatorSet) *types.ValidatorSet {
			c := s.Copy()
			c.Validators[0].VotingPower++
			return c
		}, false},
		{"another validator", func(*types.ValidatorSet) *types.ValidatorSet { return sets[0] }, false},
		{"one validator fewer", func(s *types.ValidatorSet) *types.ValidatorSet {
			c := s.Copy()
			c.Validators = c.Validators[1:]
			return c
		}, false},
	} {
		if got := sameSet(base, c.change(base)); got != c.same {
			t.Errorf("%s: same %v, want %v", c.name, got, c.same)
		}
	}
}

func TestCrossCheck(t *testing.T) {
	keyOf := func(url string) op.KeyID { return op.KeyID{url[0]} }
	for _, c := range []struct {
		name    string
		urls    []string
		answers map[string]error
		other   string
		n       int
		refused bool
	}{
		{"every other anchor agrees", []string{"a", "b", "c", "d"}, nil, "", 3, false},
		{"one disagrees", []string{"a", "b", "c", "d"}, nil, "c", 0, true},
		{"one does not answer", []string{"a", "b", "c", "d"}, map[string]error{"d": errors.New("down")}, "", 2, false},
		{"none answers", []string{"a", "b", "c", "d"}, map[string]error{"b": errors.New("down"), "c": errors.New("down"), "d": errors.New("down")}, "", 0, false},
		{"the source again at another URL", []string{"a", "a2", "b"}, nil, "", 1, false},
		{"one anchor at two URLs", []string{"a", "b", "b2", "c"}, nil, "", 2, false},
		{"only the source at another URL", []string{"a", "a2"}, nil, "", 0, false},
	} {
		asked := map[string]bool{}
		n, err := crossCheck(c.urls, 0, []op.KeyID{keyOf("a")}, func(url string) (bool, op.KeyID, error) {
			asked[url] = true
			if err := c.answers[url]; err != nil {
				return false, op.KeyID{}, err
			}
			return url != c.other, keyOf(url), nil
		})
		if asked["a"] {
			t.Fatalf("%s: asked the source again", c.name)
		}
		if c.refused != errors.Is(err, ErrJoinPriorities) || !c.refused && n != c.n {
			t.Fatalf("%s: %d %v", c.name, n, err)
		}
	}
}

func TestUnfinishedJoinDoesNotStart(t *testing.T) {
	for _, c := range []struct {
		name  string
		trust bool
		want  error
	}{
		{"a home without a pin", false, nil},
		{"a pin and no snapshot", true, ErrJoinUnfinished},
	} {
		cfg := DefaultConfig(t.TempDir())
		if c.trust {
			if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(cfg.Dir, trustFile), []byte(`{"height":42,"hash":"00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		_, err := New(fold.Ed25519P256{}, cfg)
		if !errors.Is(err, c.want) || c.want == nil && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestRPCClientShowsTheAnchorsRefusal(t *testing.T) {
	k := key(t, "busy anchor")
	chainID := []byte("writ-test")
	cert, err := anchortls.New(&k, pub(&k).ID(), chainID, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte("busy"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	keys := []fresh.Anchor{{ID: pub(&k).ID(), Key: k.Public()}}
	client := anchortls.NewClient(anchortls.Client(chainID, func() ([]fresh.Anchor, error) { return keys, nil }, time.Now), anchortls.Options{Timeout: 5 * time.Second})
	defer client.CloseIdleConnections()
	rc, err := rpcClient(srv.URL, client)
	if err != nil {
		t.Fatal(err)
	}
	h := int64(1)
	if _, err := rc.Validators(context.Background(), &h, nil, nil); !errors.Is(err, anchortls.ErrStatus) || !strings.Contains(err.Error(), "429 Too Many Requests") {
		t.Fatalf("an anchor answering 429: %v", err)
	}
}
