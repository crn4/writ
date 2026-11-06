package follow

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmtversion "github.com/cometbft/cometbft/proto/tendermint/version"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"

	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const (
	start   = 1_800_000_000
	chainID = "writ-test"
	gap     = 10
)

var ctx = context.Background()

type testChain struct {
	t       testing.TB
	root    sig.PrivateKey
	g       genesis.Genesis
	privs   map[string]types.PrivValidator
	ref     *ledger.Ledger
	headers []types.Header
	commits []*types.Commit
	txs     [][][]byte
	after   [][]state.Anchor
	counter uint64
	top     int64
}

func anchorKey(seed string) ed25519.PrivKey {
	s := sha256.Sum256([]byte(seed))
	return ed25519.GenPrivKeyFromSecret(s[:])
}

func sigKey(t testing.TB) sig.PrivateKey {
	t.Helper()
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func opPub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	o, _ := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	return o
}

func newTestChain(t testing.TB, anchors int) *testChain {
	t.Helper()
	c := &testChain{t: t, root: sigKey(t), privs: map[string]types.PrivValidator{}}
	c.g = genesis.Genesis{ChainID: chainID, Time: start, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(opPub(&c.root))}}
	for i := range anchors {
		a, _ := c.anchor(string(rune('a' + i)))
		c.g.Anchors = append(c.g.Anchors, genesis.Anchor{Validator: hex.EncodeToString(a.Validator[:]), Freshness: genesis.KeyOf(a.Freshness)})
	}
	c.ref = c.ledger()
	c.headers, c.commits, c.txs = make([]types.Header, 1), make([]*types.Commit, 1), make([][][]byte, 1)
	c.after = [][]state.Anchor{slices.Clone(c.ref.State().Control().Anchors)}
	return c
}

func (c *testChain) anchor(seed string) (op.Anchor, *sig.PrivateKey) {
	k := anchorKey(seed)
	c.privs[string(k.PubKey().Bytes())] = types.NewMockPVWithParams(k, false, false)
	var v op.ValidatorKey
	copy(v[:], k.PubKey().Bytes())
	fk := sigKey(c.t)
	return op.Anchor{Validator: v, Freshness: opPub(&fk)}, &fk
}

func (c *testChain) ledger() *ledger.Ledger {
	c.t.Helper()
	return c.ledgerIn(c.t.TempDir())
}

func (c *testChain) ledgerIn(dir string) *ledger.Ledger {
	c.t.Helper()
	if err := ledger.Init(dir, &c.g); err != nil {
		c.t.Fatal(err)
	}
	l, err := ledger.Open(dir, fold.Ed25519P256{})
	if err != nil {
		c.t.Fatal(err)
	}
	return l
}

func (c *testChain) rootOp(o *op.Op, signers ...*sig.PrivateKey) []byte {
	c.t.Helper()
	c.counter++
	o.ChainID, o.Counter, o.NotAfter = []byte(chainID), c.counter, c.ref.Time()+params.Day
	lim := c.ref.State().Params().Limits
	dr, err := draft.New(o, op.KeyID{}, &lim)
	if err != nil {
		c.t.Fatal(err)
	}
	if err := dr.SignRoot(&c.root, 0, 1, rand.Reader); err != nil {
		c.t.Fatal(err)
	}
	for _, k := range signers {
		if _, err := dr.Sign(k, rand.Reader); err != nil {
			c.t.Fatal(err)
		}
	}
	enc, err := dr.AppendEnvelope(nil, 1)
	if err != nil {
		c.t.Fatal(err)
	}
	return enc
}

func (c *testChain) grant() []byte {
	subject := sigKey(c.t)
	p, _ := op.NewPath("t1")
	a, _ := op.NewArea(op.AreaItem{Path: p, Subtree: true})
	caps, _ := op.NewCaps(op.Cap{Action: op.ActEnroll, Area: a})
	o := op.Op{Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: opPub(&subject), Label: fmt.Appendf(nil, "admin%d", c.counter), Caps: caps, NodeLimit: 2, DeviceLimit: 2,
		FactLimit: 20, Term: start + 300*params.Day}
	return c.rootOp(&o, &subject)
}

func (c *testChain) anchorSet(remove string, add ...string) []byte {
	var rm []op.ValidatorKey
	if remove != "" {
		var v op.ValidatorKey
		copy(v[:], anchorKey(remove).PubKey().Bytes())
		rm = append(rm, v)
	}
	var ad []op.Anchor
	var signers []*sig.PrivateKey
	for _, s := range add {
		a, k := c.anchor(s)
		ad, signers = append(ad, a), append(signers, k)
	}
	rv, _ := op.NewValidators(rm...)
	av, _ := op.NewAnchors(ad...)
	o := op.Op{Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rv, Add: av}
	return c.rootOp(&o, signers...)
}

func set(anchors []state.Anchor) *types.ValidatorSet {
	vs := make([]*types.Validator, len(anchors))
	for i := range anchors {
		vs[i] = types.NewValidator(ed25519.PubKey(bytes.Clone(anchors[i].Validator[:])), 1)
	}
	return types.NewValidatorSet(vs)
}

func (c *testChain) head(h int64) *block.Header {
	c.t.Helper()
	out, err := cmtblock.Header(&c.headers[h])
	if err != nil {
		c.t.Fatal(err)
	}
	return &out
}

type cmtDelivered struct {
	Header types.Header
	Commit *types.Commit
	Txs    [][]byte
}

type cmtPage struct {
	Last   int64
	Blocks []cmtDelivered
}

func encodePage(p *cmtPage) ([]byte, error) {
	out := codec.AppendArray(nil, 2)
	out = codec.AppendUint(out, uint64(p.Last))
	out = codec.AppendArray(out, uint64(len(p.Blocks)))
	for i := range p.Blocks {
		b := &p.Blocks[i]
		var err error
		if out, err = cmtblock.AppendRecord(out, &b.Header, b.Commit, txsOf(b.Txs)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func onWire(p *cmtPage) (Page, error) {
	enc, err := encodePage(p)
	if err != nil {
		return Page{}, err
	}
	return DecodePage(enc)
}

func (c *testChain) next(txs ...[]byte) {
	c.nextAt(int64(c.ref.Time())+gap, txs...)
}

func (c *testChain) nextAt(t int64, txs ...[]byte) {
	c.t.Helper()
	c.nextTime(time.Unix(t, 0).UTC(), txs...)
}

func (c *testChain) nextIn(d time.Duration, txs ...[]byte) {
	c.t.Helper()
	c.nextTime(c.headers[c.top].Time.Add(d), txs...)
}

func (c *testChain) nextTime(at time.Time, txs ...[]byte) {
	c.t.Helper()
	h := int64(len(c.headers))
	if h == 1 {
		at = time.Unix(start, 0).UTC()
	}
	t := at.Unix()
	app := c.ref.State().AppHash()
	vals, nextVals := set(c.after[max(h-2, 0)]), set(c.after[h-1])
	var last types.BlockID
	if h > 1 {
		last = types.BlockID{Hash: c.headers[h-1].Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: make([]byte, 32)}}
	}
	hdr := types.Header{Version: cmtVersion(), ChainID: chainID, Height: h, Time: at, LastBlockID: last,
		LastCommitHash: make([]byte, 32), DataHash: types.Txs(txsOf(txs)).Hash(), ValidatorsHash: vals.Hash(), NextValidatorsHash: nextVals.Hash(),
		ConsensusHash: make([]byte, 32), AppHash: app[:], LastResultsHash: make([]byte, 32), EvidenceHash: make([]byte, 32),
		ProposerAddress: vals.Validators[0].Address}
	if err := hdr.ValidateBasic(); err != nil {
		c.t.Fatalf("header %d: %v", h, err)
	}
	c.headers = append(c.headers, hdr)
	c.commits = append(c.commits, c.sign(&hdr, vals))
	c.txs = append(c.txs, txs)
	errs, err := c.ref.Block(txs, uint64(t))
	if err != nil {
		c.t.Fatal(err)
	}
	for i, e := range errs {
		if e != nil {
			c.t.Fatalf("block %d, operation %d: %v", h, i, e)
		}
	}
	c.after = append(c.after, slices.Clone(c.ref.State().Control().Anchors))
	c.top = h
}

func cmtVersion() cmtversion.Consensus { return cmtversion.Consensus{Block: version.BlockProtocol} }

func (c *testChain) sign(hdr *types.Header, vals *types.ValidatorSet) *types.Commit {
	c.t.Helper()
	return signWith(c.t, hdr, vals, func(addr []byte) types.PrivValidator {
		for _, pv := range c.privs {
			if pk, _ := pv.GetPubKey(); bytes.Equal(pk.Address(), addr) {
				return pv
			}
		}
		return nil
	})
}

func signWith(t testing.TB, hdr *types.Header, vals *types.ValidatorSet, priv func([]byte) types.PrivValidator) *types.Commit {
	t.Helper()
	id := types.BlockID{Hash: hdr.Hash(), PartSetHeader: types.PartSetHeader{Total: 1, Hash: make([]byte, 32)}}
	vs := types.NewVoteSet(chainID, hdr.Height, 0, cmtproto.PrecommitType, vals)
	var pvs []types.PrivValidator
	for _, v := range vals.Validators {
		pv := priv(v.Address)
		if pv == nil {
			t.Fatal("no key for a validator")
		}
		pvs = append(pvs, pv)
	}
	ext, err := types.MakeExtCommit(id, hdr.Height, 0, vs, pvs, hdr.Time.Add(time.Second), false)
	if err != nil {
		t.Fatal(err)
	}
	return ext.ToCommit()
}

func txsOf(raw [][]byte) []types.Tx {
	out := make([]types.Tx, len(raw))
	for i := range raw {
		out[i] = raw[i]
	}
	return out
}

func (c *testChain) quiet(n int) {
	for range n {
		c.next()
	}
}

func (c *testChain) Latest(context.Context, time.Time) (*block.Header, error) {
	if c.top < 1 {
		return nil, errors.New("no blocks")
	}
	return c.head(c.top), nil
}

type source struct {
	c     *testChain
	max   int
	edit  func(*cmtPage)
	err   error
	calls int
	asked []int64
}

func (s *source) Blocks(_ context.Context, from, to int64) (Page, error) {
	return s.page(from, to, false)
}

func (s *source) Through(_ context.Context, from, to int64) (Page, error) {
	s.asked = append(s.asked, to)
	return s.page(from, to, true)
}

func (s *source) page(from, to int64, withTo bool) (Page, error) {
	s.calls++
	if s.err != nil {
		return Page{}, s.err
	}
	if to > s.c.top || to <= from {
		return Page{}, errors.New("no such range")
	}
	limit := s.max
	if limit == 0 {
		limit = 64
	}
	p := cmtPage{Last: to}
	for h := from + 1; h <= to; h++ {
		if len(s.c.txs[h]) == 0 && !(withTo && h == to) {
			continue
		}
		if len(p.Blocks) == limit {
			p.Last = p.Blocks[len(p.Blocks)-1].Header.Height
			break
		}
		p.Blocks = append(p.Blocks, cmtDelivered{Header: s.c.headers[h], Commit: s.c.commits[h], Txs: slices.Clone(s.c.txs[h])})
	}
	if s.edit != nil {
		s.edit(&p)
	}
	return onWire(&p)
}
