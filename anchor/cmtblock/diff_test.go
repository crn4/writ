package cmtblock

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmtversion "github.com/cometbft/cometbft/proto/tendermint/version"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"

	"github.com/crn4/writ/block"
	"github.com/crn4/writ/codec"
)

var boundaryHeights = []int64{1, 2, 127, 128, 16383, 16384, 1<<21 - 1, 1 << 21, 1<<28 - 1, 1 << 28, 1<<35 + 3, 1<<62 + 5}

type fixture struct {
	chainID string
	privs   []ed25519.PrivKey
	vals    *types.ValidatorSet
	ours    *block.Validators
	header  types.Header
	commit  *types.Commit
	txs     types.Txs
}

func privKey(seed uint64) ed25519.PrivKey {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], seed)
	s := sha256.Sum256(b[:])
	return ed25519.GenPrivKeyFromSecret(s[:])
}

func randHash(r *rand.Rand, emptyChance int) []byte {
	if r.IntN(emptyChance) == 0 {
		return nil
	}
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

func randTime(r *rand.Rand) time.Time {
	s := int64(r.Uint64N(4_000_000_000))
	if r.IntN(16) == 0 {
		s = block.MinSeconds + int64(r.Uint64N(uint64(block.MaxSeconds-block.MinSeconds)))
	}
	var ns int64
	if r.IntN(2) == 0 {
		ns = int64(r.Uint64N(1_000_000_000))
	}
	return time.Unix(s, ns).UTC()
}

func newFixture(r *rand.Rand, n int) *fixture {
	f := &fixture{chainID: "writ-" + string(rune('a'+r.IntN(26)))}
	if r.IntN(4) == 0 {
		f.chainID = string(bytes.Repeat([]byte{'c'}, 1+r.IntN(block.MaxChainIDSize)))
	}
	seed := r.Uint64()
	vs := make([]*types.Validator, n)
	keys := make([][block.KeySize]byte, n)
	for i := range n {
		k := privKey(seed + uint64(i))
		f.privs = append(f.privs, k)
		vs[i] = types.NewValidator(k.PubKey(), 1)
		keys[i] = [block.KeySize]byte(k.PubKey().Bytes())
	}
	f.vals = types.NewValidatorSet(vs)
	var err error
	if f.ours, err = block.NewValidators(keys); err != nil {
		panic(err)
	}
	height := boundaryHeights[r.IntN(len(boundaryHeights))]
	if r.IntN(2) == 0 {
		height = 1 + int64(r.Uint64N(1<<40))
	}
	for range r.IntN(4) {
		tx := make([]byte, r.IntN(300))
		for i := range tx {
			tx[i] = byte(r.Uint32())
		}
		f.txs = append(f.txs, tx)
	}
	var last types.BlockID
	if height > 1 || r.IntN(8) == 0 {
		last = types.BlockID{Hash: randHash(r, 16), PartSetHeader: types.PartSetHeader{Total: r.Uint32N(5), Hash: randHash(r, 8)}}
	}
	f.header = types.Header{
		Version: cmtversion.Consensus{Block: version.BlockProtocol, App: r.Uint64N(3)}, ChainID: f.chainID, Height: height,
		Time: randTime(r), LastBlockID: last, LastCommitHash: randHash(r, 4), DataHash: f.txs.Hash(),
		ValidatorsHash: f.vals.Hash(), NextValidatorsHash: f.vals.Hash(), ConsensusHash: randHash(r, 4),
		AppHash: randHash(r, 4), LastResultsHash: randHash(r, 3), EvidenceHash: randHash(r, 3),
		ProposerAddress: f.vals.Validators[r.IntN(n)].Address,
	}
	if height == 1 {
		f.header.LastCommitHash = nil
	}
	f.commit = f.sign(r, f.header.Hash(), r.Int32N(3))
	return f
}

func (f *fixture) blockID(hash []byte) types.BlockID {
	ph := sha256.Sum256(hash)
	return types.BlockID{Hash: hash, PartSetHeader: types.PartSetHeader{Total: 1, Hash: ph[:]}}
}

func (f *fixture) priv(addr []byte) (ed25519.PrivKey, bool) {
	for _, k := range f.privs {
		if bytes.Equal(k.PubKey().Address(), addr) {
			return k, true
		}
	}
	return nil, false
}

func (f *fixture) sign(r *rand.Rand, hash []byte, round int32) *types.Commit {
	c := &types.Commit{Height: f.header.Height, Round: round, BlockID: f.blockID(hash)}
	for _, v := range f.vals.Validators {
		ts := f.header.Time.Add(time.Duration(r.Int64N(int64(time.Hour))))
		if r.IntN(3) == 0 {
			ts = ts.Truncate(time.Second)
		}
		cs := types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: v.Address, Timestamp: ts}
		c.Signatures = append(c.Signatures, cs)
	}
	for i := range c.Signatures {
		f.resign(c, i)
	}
	return c
}

func (f *fixture) resign(c *types.Commit, i int) {
	cs := &c.Signatures[i]
	if cs.BlockIDFlag == types.BlockIDFlagAbsent {
		return
	}
	k, ok := f.priv(cs.ValidatorAddress)
	if !ok {
		return
	}
	defer func() { _ = recover() }()
	vote := c.GetVote(int32(i))
	sig, err := k.Sign(types.VoteSignBytes(f.chainID, vote.ToProto()))
	if err != nil {
		panic(err)
	}
	cs.Signature = sig
}

type verdict struct {
	headerHash []byte
	verify     bool
	signed     bool
}

func cometVerdict(chainID string, vals *types.ValidatorSet, h *types.Header, c *types.Commit) (v verdict) {
	v.headerHash = h.Hash()
	v.verify = cometVerify(chainID, vals, types.BlockID{Hash: v.headerHash, PartSetHeader: c.BlockID.PartSetHeader}, h.Height, c)
	v.signed = func() (ok bool) {
		defer func() {
			if recover() != nil {
				ok = false
			}
		}()
		sh := types.SignedHeader{Header: h, Commit: c}
		return sh.ValidateBasic(chainID) == nil && bytes.Equal(h.ValidatorsHash, vals.Hash()) &&
			types.VerifyCommitLight(chainID, vals, c.BlockID, h.Height, c) == nil
	}()
	return v
}

func cometVerify(chainID string, vals *types.ValidatorSet, id types.BlockID, height int64, c *types.Commit) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return c.ValidateBasic() == nil && types.VerifyCommitLight(chainID, vals, id, height, c) == nil
}

func ourVerdict(chainID string, vals *block.Validators, h *types.Header, c *types.Commit, wire bool) (v verdict, representable bool) {
	bh, herr := Header(h)
	bc, cerr := Commit(c)
	if herr == nil {
		if hash, ok := bh.Hash(); ok {
			v.headerHash = hash[:]
		}
	}
	if herr != nil || cerr != nil {
		return v, false
	}
	if wire {
		rec := block.AppendRecord(nil, &bh, &bc, nil)
		d := codec.NewDecoder(rec)
		var r block.Record
		if err := block.DecodeRecord(&d, &r, unlimited()); err != nil || d.Done() != nil {
			return v, false
		}
		if !bytes.Equal(block.AppendRecord(nil, &r.Header, &r.Commit, nil), rec) {
			panic("the record does not round-trip")
		}
		bh, bc = r.Header, r.Commit
	}
	id := ID(types.BlockID{Hash: v.headerHash, PartSetHeader: c.BlockID.PartSetHeader})
	v.verify = vals.Verify([]byte(chainID), &id, bh.Height, &bc) == nil
	_, err := block.VerifySigned([]byte(chainID), &bh, &bc, vals)
	v.signed = err == nil
	return v, true
}

func compare(t *testing.T, name string, f *fixture, h *types.Header, c *types.Commit) bool {
	t.Helper()
	want := cometVerdict(f.chainID, f.vals, h, c)
	for _, wire := range []bool{false, true} {
		got, representable := ourVerdict(f.chainID, f.ours, h, c, wire)
		if c.Height < 1 {
			if got.verify || got.signed || want.signed {
				t.Fatalf("%s: a commit below height 1: ours %v %v, CometBFT signed %v", name, got.verify, got.signed, want.signed)
			}
			continue
		}
		if !representable {
			if got.verify || got.signed || want.verify || want.signed {
				t.Fatalf("%s: a commit without a wire form: ours %v %v, CometBFT %v %v", name, got.verify, got.signed, want.verify, want.signed)
			}
			continue
		}
		if !bytes.Equal(got.headerHash, want.headerHash) {
			t.Fatalf("%s: header hash %X, CometBFT %X", name, got.headerHash, want.headerHash)
		}
		if got.verify != want.verify || got.signed != want.signed {
			t.Fatalf("%s (wire %v): verify %v signed %v, CometBFT verify %v signed %v", name, wire, got.verify, got.signed, want.verify, want.signed)
		}
	}
	return want.signed
}

type mutation struct {
	name string
	edit func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string
}

func cloneCommit(c *types.Commit) *types.Commit {
	out := *c
	out.Signatures = make([]types.CommitSig, len(c.Signatures))
	for i, s := range c.Signatures {
		s.ValidatorAddress = slices.Clone(s.ValidatorAddress)
		s.Signature = slices.Clone(s.Signature)
		out.Signatures[i] = s
	}
	out.BlockID.Hash = slices.Clone(c.BlockID.Hash)
	out.BlockID.PartSetHeader.Hash = slices.Clone(c.BlockID.PartSetHeader.Hash)
	return &out
}

var mutations = []mutation{
	{"none", func(*rand.Rand, *fixture, *types.Header, *types.Commit) string { return "" }},
	{"flip a signature byte", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		s := c.Signatures[r.IntN(len(c.Signatures))].Signature
		if len(s) > 0 {
			s[r.IntN(len(s))] ^= 1 << r.IntN(8)
		}
		return ""
	}},
	{"absent with a signature", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Signatures[r.IntN(len(c.Signatures))].BlockIDFlag = types.BlockIDFlagAbsent
		return ""
	}},
	{"absent", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Signatures[r.IntN(len(c.Signatures))] = types.NewCommitSigAbsent()
		return ""
	}},
	{"nil with the commit signature", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Signatures[r.IntN(len(c.Signatures))].BlockIDFlag = types.BlockIDFlagNil
		return ""
	}},
	{"nil signed", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		i := r.IntN(len(c.Signatures))
		c.Signatures[i].BlockIDFlag = types.BlockIDFlagNil
		f.resign(c, i)
		return ""
	}},
	{"unknown flag", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Signatures[r.IntN(len(c.Signatures))].BlockIDFlag = types.BlockIDFlag(4 + r.IntN(3))
		return ""
	}},
	{"nil without a signature", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		i := r.IntN(len(c.Signatures))
		c.Signatures[i].BlockIDFlag = types.BlockIDFlagNil
		c.Signatures[i].Signature = nil
		return ""
	}},
	{"header of another chain signed for this one", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		h.ChainID = "writ-elsewhere"
		c.BlockID = f.blockID(h.Hash())
		for i := range c.Signatures {
			f.resign(c, i)
		}
		return ""
	}},
	{"one signature fewer", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Signatures = slices.Delete(c.Signatures, len(c.Signatures)-1, len(c.Signatures))
		return ""
	}},
	{"one signature more", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Signatures = append(c.Signatures, c.Signatures[r.IntN(len(c.Signatures))])
		return ""
	}},
	{"swap two signatures", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		i, j := r.IntN(len(c.Signatures)), r.IntN(len(c.Signatures))
		c.Signatures[i], c.Signatures[j] = c.Signatures[j], c.Signatures[i]
		return ""
	}},
	{"a signature of another validator", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		i, j := r.IntN(len(c.Signatures)), r.IntN(len(c.Signatures))
		c.Signatures[i].Signature = slices.Clone(c.Signatures[j].Signature)
		return ""
	}},
	{"address of another validator", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		i, j := r.IntN(len(c.Signatures)), r.IntN(len(c.Signatures))
		c.Signatures[i].ValidatorAddress = slices.Clone(c.Signatures[j].ValidatorAddress)
		return ""
	}},
	{"short address", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		i := r.IntN(len(c.Signatures))
		a := c.Signatures[i].ValidatorAddress
		c.Signatures[i].ValidatorAddress = a[:r.IntN(len(a)+1)]
		return ""
	}},
	{"short signature", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		i := r.IntN(len(c.Signatures))
		sg := c.Signatures[i].Signature
		c.Signatures[i].Signature = sg[:r.IntN(len(sg)+1)]
		return ""
	}},
	{"long signature", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		i := r.IntN(len(c.Signatures))
		c.Signatures[i].Signature = append(c.Signatures[i].Signature, 0)
		return ""
	}},
	{"signature time moved", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		i := r.IntN(len(c.Signatures))
		c.Signatures[i].Timestamp = c.Signatures[i].Timestamp.Add(time.Duration(1 + r.IntN(2e9)))
		return ""
	}},
	{"other chain", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		return f.chainID + "x"
	}},
	{"chain id prefix", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		return f.chainID[:len(f.chainID)-1]
	}},
	{"commit height", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Height += int64(1 + r.IntN(2))
		return ""
	}},
	{"commit height re-signed", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Height++
		for i := range c.Signatures {
			f.resign(c, i)
		}
		return ""
	}},
	{"round", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Round++
		return ""
	}},
	{"block hash", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		if len(c.BlockID.Hash) > 0 {
			c.BlockID.Hash[r.IntN(len(c.BlockID.Hash))] ^= 1
		}
		return ""
	}},
	{"block hash re-signed", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		if len(c.BlockID.Hash) > 0 {
			c.BlockID.Hash[r.IntN(len(c.BlockID.Hash))] ^= 1
		}
		for i := range c.Signatures {
			f.resign(c, i)
		}
		return ""
	}},
	{"part set", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.BlockID.PartSetHeader.Total++
		return ""
	}},
	{"part set re-signed", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.BlockID.PartSetHeader.Hash = nil
		for i := range c.Signatures {
			f.resign(c, i)
		}
		return ""
	}},
	{"odd part set hash", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.BlockID.PartSetHeader.Hash = bytes.Repeat([]byte{9}, 1+r.IntN(300))
		return ""
	}},
	{"long chain id", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		return string(bytes.Repeat([]byte{'l'}, block.MaxChainIDSize+1+r.IntN(200)))
	}},
	{"header field changed", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		switch r.IntN(8) {
		case 0:
			h.AppHash = append(slices.Clone(h.AppHash), 1)
		case 1:
			h.Time = h.Time.Add(time.Nanosecond)
		case 2:
			h.Height++
		case 3:
			h.DataHash = nil
		case 4:
			h.Version.App++
		case 5:
			h.LastBlockID.PartSetHeader.Total++
		case 6:
			h.ProposerAddress = f.vals.Validators[r.IntN(len(f.vals.Validators))].Address
		default:
			h.EvidenceHash = make([]byte, 32)
		}
		return ""
	}},
	{"header and commit re-signed", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		h.AppHash = randHash(r, 2)
		h.Time = h.Time.Add(time.Duration(r.IntN(3)) * time.Second)
		c.BlockID = f.blockID(h.Hash())
		for i := range c.Signatures {
			f.resign(c, i)
		}
		return ""
	}},
	{"header names another set", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		h.ValidatorsHash = randHash(r, 3)
		c.BlockID = f.blockID(h.Hash())
		for i := range c.Signatures {
			f.resign(c, i)
		}
		return ""
	}},
	{"invalid header re-signed", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		switch r.IntN(5) {
		case 0:
			h.Version.Block++
		case 1:
			h.ProposerAddress = h.ProposerAddress[:19]
		case 2:
			h.LastResultsHash = []byte{1}
		case 3:
			h.ChainID = string(bytes.Repeat([]byte{'x'}, block.MaxChainIDSize+1))
		default:
			h.LastBlockID.Hash = []byte{1, 2}
		}
		c.BlockID = f.blockID(h.Hash())
		for i := range c.Signatures {
			f.resign(c, i)
		}
		return ""
	}},
	{"exactly two thirds", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		n := len(c.Signatures)
		keep := n * 2 / 3
		order := r.Perm(n)
		for _, i := range order[keep:] {
			if r.IntN(2) == 0 {
				c.Signatures[i] = types.NewCommitSigAbsent()
			} else {
				c.Signatures[i].BlockIDFlag = types.BlockIDFlagNil
				f.resign(c, i)
			}
		}
		return ""
	}},
	{"just above two thirds", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		n := len(c.Signatures)
		keep := n*2/3 + 1
		for _, i := range r.Perm(n)[keep:] {
			c.Signatures[i] = types.NewCommitSigAbsent()
		}
		return ""
	}},
	{"bad signature after the quorum", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		if s := c.Signatures[len(c.Signatures)-1].Signature; len(s) > 0 {
			s[0] ^= 1
		}
		return ""
	}},
	{"bad address after the quorum", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		if a := c.Signatures[len(c.Signatures)-1].ValidatorAddress; len(a) > 0 {
			a[0] ^= 1
		}
		return ""
	}},
	{"height zero", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Height, h.Height = 0, 0
		return ""
	}},
	{"height zero re-signed", func(r *rand.Rand, f *fixture, h *types.Header, c *types.Commit) string {
		c.Height, h.Height = 0, 0
		for i := range c.Signatures {
			f.resign(c, i)
		}
		return ""
	}},
}

func runCase(t *testing.T, r *rand.Rand, n int, muts []int) bool {
	t.Helper()
	f := newFixture(r, n)
	h, c := f.header, cloneCommit(f.commit)
	if !compare(t, "fresh", f, &h, c) {
		t.Fatal("a fresh commit is rejected")
	}
	chainID := f.chainID
	name := ""
	for _, m := range muts {
		mu := mutations[m%len(mutations)]
		if len(c.Signatures) == 0 {
			break
		}
		name += mu.name + "; "
		if other := mu.edit(r, f, &h, c); other != "" {
			chainID = other
		}
	}
	if chainID != f.chainID {
		saved := f.chainID
		f.chainID = chainID
		defer func() { f.chainID = saved }()
	}
	return compare(t, name, f, &h, c)
}

func TestDifferentialMatrix(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	accepted, total := 0, 0
	for n := 1; n <= 7; n++ {
		for m := range mutations {
			for range 6 {
				if runCase(t, r, n, []int{m}) {
					accepted++
				}
				total++
			}
		}
	}
	for range 300 {
		if runCase(t, r, 1+r.IntN(7), []int{r.IntN(len(mutations)), r.IntN(len(mutations))}) {
			accepted++
		}
		total++
	}
	t.Logf("%d of %d cases accepted by both", accepted, total)
	if accepted == 0 || accepted == total {
		t.Fatal("the matrix does not exercise both outcomes")
	}
}

func TestDifferentialMutationOutcomes(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for _, c := range []struct {
		n      int
		m      string
		accept bool
	}{
		{1, "none", true},
		{1, "flip a signature byte", false},
		{1, "absent", false},
		{1, "nil signed", false},
		{3, "exactly two thirds", false},
		{6, "exactly two thirds", false},
		{4, "just above two thirds", true},
		{7, "just above two thirds", true},
		{4, "bad signature after the quorum", true},
		{4, "bad address after the quorum", true},
		{4, "one signature fewer", false},
		{4, "one signature more", false},
		{4, "other chain", false},
		{4, "commit height re-signed", false},
		{4, "round", false},
		{4, "block hash re-signed", false},
		{4, "header names another set", false},
		{2, "absent with a signature", false},
		{3, "odd part set hash", false},
		{3, "long chain id", false},
		{4, "header of another chain signed for this one", false},
		{1, "nil without a signature", false},
		{4, "height zero re-signed", false},
	} {
		f := newFixture(r, c.n)
		h, cm := f.header, cloneCommit(f.commit)
		i := slices.IndexFunc(mutations, func(m mutation) bool { return m.name == c.m })
		if other := mutations[i].edit(r, f, &h, cm); other != "" {
			f.chainID = other
		}
		if got := compare(t, c.m, f, &h, cm); got != c.accept {
			t.Errorf("%d validators, %s: accepted %v", c.n, c.m, got)
		}
	}
}

func TestEncodingMatrix(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	for _, height := range boundaryHeights {
		for _, nanos := range []int{0, 1, 999_999_999} {
			for _, txs := range []int{0, 1, 3, 17} {
				f := newFixture(r, 1+r.IntN(7))
				h := f.header
				h.Height = height
				h.Time = time.Unix(int64(r.Uint64N(1<<33)), int64(nanos)).UTC()
				f.txs = nil
				for i := range txs {
					f.txs = append(f.txs, types.Tx{byte(i), byte(height)})
				}
				h.DataHash = f.txs.Hash()
				raw := make([][]byte, len(f.txs))
				for i := range f.txs {
					raw[i] = f.txs[i]
				}
				if got := block.DataHash(raw); !bytes.Equal(got[:], h.DataHash) {
					t.Fatalf("data hash of %d transactions", txs)
				}
				if height == 1 {
					h.LastBlockID, h.LastCommitHash = types.BlockID{}, nil
				}
				h.EvidenceHash, h.LastResultsHash = nil, nil
				if r.IntN(2) == 0 {
					h.EvidenceHash, h.LastResultsHash = types.EvidenceList{}.Hash(), types.ABCIResults{}.Hash()
				}
				f.header = h
				c := f.sign(r, h.Hash(), int32(r.IntN(2)))
				if !compare(t, "matrix", f, &h, c) {
					t.Fatalf("height %d nanos %d: a valid commit is rejected", height, nanos)
				}
			}
		}
	}
}

func TestValidatorSetHash(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 8))
	for n := 1; n <= 7; n++ {
		for range 20 {
			f := newFixture(r, n)
			if got, want := f.ours.Hash(), f.vals.Hash(); !bytes.Equal(got[:], want) {
				t.Fatalf("%d validators: %X, CometBFT %X", n, got, want)
			}
		}
	}
	k := privKey(1)
	if _, err := block.NewValidators([][block.KeySize]byte{[32]byte(k.PubKey().Bytes()), [32]byte(k.PubKey().Bytes())}); err == nil {
		t.Fatal("a duplicate key is accepted")
	}
	if _, err := block.NewValidators(nil); err == nil {
		t.Fatal("an empty set is accepted")
	}
}

func TestSignBytes(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 10))
	for range 200 {
		f := newFixture(r, 1+r.IntN(7))
		c := f.commit
		if r.IntN(4) == 0 {
			c.Round = 0
		}
		bc, err := Commit(c)
		if err != nil {
			t.Fatal(err)
		}
		for i := range c.Signatures {
			want := c.VoteSignBytes(f.chainID, int32(i))
			if got := block.AppendSignBytes(nil, []byte(f.chainID), &bc, bc.Sigs[i].Time); !bytes.Equal(got, want) {
				t.Fatalf("sign bytes %X, CometBFT %X", got, want)
			}
		}
	}
}

func TestCometSigners(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	for n := 1; n <= 7; n++ {
		vals, pvs := types.RandValidatorSet(n, 1)
		keys := make([][block.KeySize]byte, n)
		for i, v := range vals.Validators {
			keys[i] = [block.KeySize]byte(v.PubKey.Bytes())
		}
		ours, err := block.NewValidators(keys)
		if err != nil {
			t.Fatal(err)
		}
		height := boundaryHeights[r.IntN(len(boundaryHeights))]
		b := types.MakeBlock(height, []types.Tx{{1, 2}}, &types.Commit{Height: height - 1}, nil)
		b.ChainID, b.ValidatorsHash, b.NextValidatorsHash, b.ProposerAddress = "writ-real", vals.Hash(), vals.Hash(), vals.Validators[0].Address
		b.Version = cmtversion.Consensus{Block: version.BlockProtocol}
		b.Time = randTime(r)
		parts, err := b.MakePartSet(types.BlockPartSizeBytes)
		if err != nil {
			t.Fatal(err)
		}
		id := types.BlockID{Hash: b.Hash(), PartSetHeader: parts.Header()}
		vs := types.NewVoteSet("writ-real", height, 0, cmtproto.PrecommitType, vals)
		ext, err := types.MakeExtCommit(id, height, 0, vs, pvs, b.Time.Add(time.Second), false)
		if err != nil {
			t.Fatal(err)
		}
		f := &fixture{chainID: "writ-real", vals: vals, ours: ours}
		if !compare(t, "CometBFT signers", f, &b.Header, ext.ToCommit()) {
			t.Fatal("a commit made by CometBFT is rejected")
		}
	}
}

func FuzzDifferential(f *testing.F) {
	for i := range mutations {
		f.Add(uint64(i), uint8(i%7), []byte{byte(i)})
	}
	f.Fuzz(func(t *testing.T, seed uint64, n uint8, muts []byte) {
		if len(muts) > 4 {
			muts = muts[:4]
		}
		r := rand.New(rand.NewPCG(seed, uint64(n)))
		ms := make([]int, len(muts))
		for i, m := range muts {
			ms[i] = int(m)
		}
		runCase(t, r, 1+int(n)%7, ms)
	})
}

func cometTime(t block.Time) time.Time {
	return time.Unix(int64(t.Seconds), int64(t.Nanos)).UTC()
}

func cometID(id *block.ID) types.BlockID {
	return types.BlockID{Hash: id.Hash, PartSetHeader: types.PartSetHeader{Total: id.Parts.Total, Hash: id.Parts.Hash}}
}

func cometHeader(h *block.Header) types.Header {
	return types.Header{
		Version: cmtversion.Consensus{Block: h.Block, App: h.App}, ChainID: string(h.ChainID), Height: h.Height, Time: cometTime(h.Time),
		LastBlockID: cometID(&h.LastBlock), LastCommitHash: h.LastCommit, DataHash: h.Data, ValidatorsHash: h.Validators,
		NextValidatorsHash: h.NextValidators, ConsensusHash: h.Consensus, AppHash: h.AppHash, LastResultsHash: h.LastResults,
		EvidenceHash: h.Evidence, ProposerAddress: h.Proposer,
	}
}

func cometCommit(c *block.Commit) *types.Commit {
	out := &types.Commit{Height: c.Height, Round: c.Round, BlockID: cometID(&c.BlockID)}
	for _, s := range c.Sigs {
		if s.Flag == block.FlagAbsent {
			out.Signatures = append(out.Signatures, types.NewCommitSigAbsent())
			continue
		}
		out.Signatures = append(out.Signatures, types.CommitSig{BlockIDFlag: types.BlockIDFlag(s.Flag), ValidatorAddress: s.Address,
			Timestamp: cometTime(s.Time), Signature: s.Signature})
	}
	return out
}

func FuzzWire(f *testing.F) {
	r := rand.New(rand.NewPCG(13, 14))
	for range 16 {
		fx := newFixture(r, 1+r.IntN(7))
		rec, err := AppendRecord(nil, &fx.header, fx.commit, fx.txs)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(rec)
	}
	vals, _ := types.RandValidatorSet(1, 1)
	ours, err := block.NewValidators([][block.KeySize]byte{[block.KeySize]byte(vals.Validators[0].PubKey.Bytes())})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		d := codec.NewDecoder(b)
		var rec block.Record
		if block.DecodeRecord(&d, &rec, unlimited()) != nil || d.Done() != nil {
			return
		}
		if !bytes.Equal(block.AppendRecord(nil, &rec.Header, &rec.Commit, rec.Txs), b) {
			t.Fatal("a decoded record does not encode back to its bytes")
		}
		h, c := cometHeader(&rec.Header), cometCommit(&rec.Commit)
		if got, ok := rec.Header.Hash(); ok != (h.Hash() != nil) || ok && !bytes.Equal(got[:], h.Hash()) {
			t.Fatalf("header hash %X, CometBFT %X", got, h.Hash())
		}
		if (rec.Header.Validate() == nil) != (h.ValidateBasic() == nil) {
			t.Fatalf("header validity %v, CometBFT %v", rec.Header.Validate(), h.ValidateBasic())
		}
		if (rec.Commit.Validate() == nil) != (c.ValidateBasic() == nil) {
			t.Fatalf("commit validity %v, CometBFT %v", rec.Commit.Validate(), c.ValidateBasic())
		}
		raw := make(types.Txs, len(rec.Txs))
		for i := range rec.Txs {
			raw[i] = rec.Txs[i]
		}
		if got := block.DataHash(rec.Txs); !bytes.Equal(got[:], raw.Hash()) {
			t.Fatal("data hash differs")
		}
		chainID := string(rec.Header.ChainID)
		id := rec.Commit.BlockID
		if got, want := ours.Verify(rec.Header.ChainID, &id, rec.Commit.Height, &rec.Commit) == nil, c.Height >= 1 && cometVerify(chainID, vals, c.BlockID, c.Height, c); got != want {
			t.Fatalf("verify %v, CometBFT %v", got, want)
		}
	})
}

func TestOldTimes(t *testing.T) {
	r := rand.New(rand.NewPCG(15, 16))
	for _, c := range []struct {
		name   string
		accept bool
		edit   func(f *fixture, h *types.Header, c *types.Commit)
	}{
		{"a nil vote before 1970", true, func(f *fixture, h *types.Header, c *types.Commit) {
			c.Signatures[len(c.Signatures)-1].BlockIDFlag = types.BlockIDFlagNil
			c.Signatures[len(c.Signatures)-1].Timestamp = time.Unix(-1, 0)
		}},
		{"a commit vote of year 1", true, func(f *fixture, h *types.Header, c *types.Commit) {
			c.Signatures[0].Timestamp = time.Time{}
			f.resign(c, 0)
		}},
		{"a commit vote of 1960", true, func(f *fixture, h *types.Header, c *types.Commit) {
			c.Signatures[1].Timestamp = time.Date(1960, 1, 2, 3, 4, 5, 6, time.UTC)
			f.resign(c, 1)
		}},
		{"a header before 1970", true, func(f *fixture, h *types.Header, c *types.Commit) {
			h.Time = time.Unix(-5, 7).UTC()
			c.BlockID = f.blockID(h.Hash())
			for i := range c.Signatures {
				f.resign(c, i)
			}
		}},
	} {
		f := newFixture(r, 4)
		h, cm := f.header, cloneCommit(f.commit)
		c.edit(f, &h, cm)
		if got := compare(t, c.name, f, &h, cm); got != c.accept {
			t.Errorf("%s: accepted %v", c.name, got)
		}
	}
	f := newFixture(r, 4)
	h, cm := f.header, cloneCommit(f.commit)
	cm.Signatures[3].BlockIDFlag = types.BlockIDFlagNil
	cm.Signatures[3].Timestamp = time.Unix(block.MaxSeconds+1, 0)
	if _, representable := ourVerdict(f.chainID, f.ours, &h, cm, true); representable {
		t.Fatal("a vote after the year 9999 has a wire form")
	}
}

func unlimited() *int {
	n := 1 << 40
	return &n
}
