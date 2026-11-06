package light

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtlight "github.com/cometbft/cometbft/light"
	lighthttp "github.com/cometbft/cometbft/light/provider/http"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmtversion "github.com/cometbft/cometbft/proto/tendermint/version"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"

	"github.com/crn4/writ/agent/follow"
)

const testChainID = "writ-test"

type signers struct {
	vals *types.ValidatorSet
	pvs  map[string]types.PrivValidator
}

func testSigners(n int) *signers {
	s := &signers{pvs: map[string]types.PrivValidator{}}
	var vs []*types.Validator
	for i := range n {
		k := ed25519.GenPrivKeyFromSecret([]byte{byte(i), 'k'})
		s.pvs[string(k.PubKey().Address())] = types.NewMockPVWithParams(k, false, false)
		vs = append(vs, types.NewValidator(k.PubKey(), 1))
	}
	s.vals = types.NewValidatorSet(vs)
	return s
}

func testSet(n int) *types.ValidatorSet { return testSigners(n).vals }

func (s *signers) header(height int64, app byte) types.Header {
	return types.Header{Version: cmtversion.Consensus{Block: version.BlockProtocol}, ChainID: testChainID, Height: height,
		Time: time.Unix(1_800_000_000+height, 0).UTC(), LastCommitHash: make([]byte, 32), DataHash: types.Txs(nil).Hash(),
		ValidatorsHash: s.vals.Hash(), NextValidatorsHash: s.vals.Hash(), ConsensusHash: make([]byte, 32), AppHash: bytes.Repeat([]byte{app}, 32),
		LastResultsHash: make([]byte, 32), EvidenceHash: make([]byte, 32), ProposerAddress: s.vals.Validators[0].Address}
}

func (s *signers) sign(t *testing.T, hdr *types.Header, n int) *types.Commit {
	t.Helper()
	id := types.BlockID{Hash: hdr.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: make([]byte, 32)}}
	vs := types.NewVoteSet(testChainID, hdr.Height, 0, cmtproto.PrecommitType, s.vals)
	var pvs []types.PrivValidator
	for _, v := range s.vals.Validators {
		pvs = append(pvs, s.pvs[string(v.Address)])
	}
	ext, err := types.MakeExtCommit(id, hdr.Height, 0, vs, pvs, hdr.Time.Add(time.Second), false)
	if err != nil {
		t.Fatal(err)
	}
	commit := ext.ToCommit()
	for i := n; i < len(commit.Signatures); i++ {
		commit.Signatures[i] = types.NewCommitSigAbsent()
	}
	return commit
}

func TestConflicting(t *testing.T) {
	s := testSigners(4)
	block := func(hdr types.Header, commit *types.Commit) *types.LightBlock {
		return &types.LightBlock{SignedHeader: &types.SignedHeader{Header: &hdr, Commit: commit}, ValidatorSet: s.vals}
	}
	trusted := s.header(1, 1)
	honest := block(trusted, s.sign(t, &trusted, 4))
	other := s.header(1, 2)
	unsigned := honest.Commit.Clone()
	unsigned.BlockID.Hash = other.Hash()
	higher := s.header(2, 1)
	trust := honest.Hash()
	for _, tc := range []struct {
		name   string
		blocks []*types.LightBlock
		liars  []int
		want   error
	}{
		{"all honest", []*types.LightBlock{honest, honest, nil, honest}, nil, nil},
		{"another header without its set's signatures", []*types.LightBlock{honest, block(other, unsigned), honest, nil}, []int{1}, nil},
		{"another header signed by a third", []*types.LightBlock{honest, honest, block(other, s.sign(t, &other, 1)), honest}, []int{2}, nil},
		{"another header signed by more than a third", []*types.LightBlock{honest, block(other, s.sign(t, &other, 2)), honest, honest}, nil, cmtlight.ErrLightClientAttack},
		{"no anchor gives the trusted header", []*types.LightBlock{nil, block(other, unsigned), nil, nil}, nil, ErrNoTrusted},
		{"another height", []*types.LightBlock{honest, block(higher, s.sign(t, &higher, 4)), honest, honest}, []int{1}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			liars, err := conflicting(testChainID, trust, tc.blocks)
			if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) || !slices.Equal(liars, tc.liars) {
				t.Fatalf("%v %v, want %v %v", liars, err, tc.liars, tc.want)
			}
		})
	}
}

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		err   error
		fatal bool
		is    error
	}{
		{cmtlight.ErrLightClientAttack, true, follow.ErrConflict},
		{fmt.Errorf("init: %w", cmtlight.ErrLightClientAttack), true, follow.ErrConflict},
		{fmt.Errorf("init: %w", cmtlight.ErrConflictingHeaders{Block: &types.LightBlock{SignedHeader: &types.SignedHeader{Header: &types.Header{}}}, WitnessIndex: 1}), false, nil},
		{cmtlight.ErrProposerPrioritiesDiverge{WitnessIndex: 1}, false, nil},
		{fmt.Errorf("verify: %w", cmtlight.ErrOldHeaderExpired{At: time.Unix(1, 0), Now: time.Unix(2, 0)}), true, follow.ErrExpired},
		{cmtlight.ErrNoWitnesses, false, nil},
		{follow.ErrBlock, false, nil},
		{context.DeadlineExceeded, false, nil},
		{nil, false, nil},
	} {
		got := classify(c.err)
		if follow.Fatal(got) != c.fatal || Fatal(c.err) != c.fatal || c.is != nil && !errors.Is(got, c.is) || c.is == nil && fmt.Sprint(got) != fmt.Sprint(c.err) {
			t.Errorf("%v: %v, fatal %v", c.err, got, follow.Fatal(got))
		}
	}
	var expired cmtlight.ErrOldHeaderExpired
	if !errors.As(classify(cmtlight.ErrOldHeaderExpired{}), &expired) {
		t.Error("the expired header is not kept")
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
	p := lighthttp.NewWithClient(testChainID, c.c)
	start := time.Now()
	if _, err := p.LightBlock(context.Background(), 5); err == nil {
		t.Fatal("a silent anchor answered")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("a silent anchor held the light client for %v", d)
	}
}

func TestRootChecksTheSignedHeader(t *testing.T) {
	for _, sh := range []*types.SignedHeader{nil, {}, {Header: &types.Header{}}, {Commit: &types.Commit{}}} {
		if err := Root(nil, sh, time.Now(), time.Hour, time.Second); !errors.Is(err, follow.ErrSource) {
			t.Errorf("%v: %v", sh, err)
		}
	}
}
