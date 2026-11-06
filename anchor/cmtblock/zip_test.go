package cmtblock_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/rand/v2"
	"os"
	"testing"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtversion "github.com/cometbft/cometbft/proto/tendermint/version"
	"github.com/cometbft/cometbft/types"
	"github.com/cometbft/cometbft/version"

	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/block"
)

const vectors = "testdata/zip215.json.gz"

type vec struct{ pk, sig []byte }

func load(t *testing.T) []vec {
	f, err := os.Open(vectors)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rd, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var raw [][2]string
	if err := json.NewDecoder(rd).Decode(&raw); err != nil {
		t.Fatal(err)
	}
	out := make([]vec, len(raw))
	for i, r := range raw {
		out[i].pk, _ = hex.DecodeString(r[0])
		out[i].sig, _ = hex.DecodeString(r[1])
	}
	return out
}

type member struct {
	pub  ed25519.PubKey
	priv ed25519.PrivKey
	sig  []byte
}

type fixture struct {
	chainID string
	members map[string]member
	vals    *types.ValidatorSet
	ours    *block.Validators
	header  types.Header
}

func build(t *testing.T, chainID string, ms []member, height int64) *fixture {
	f := &fixture{chainID: chainID, members: map[string]member{}}
	vs := make([]*types.Validator, len(ms))
	keys := make([][block.KeySize]byte, len(ms))
	for i, m := range ms {
		vs[i] = types.NewValidator(m.pub, 1)
		keys[i] = [block.KeySize]byte(m.pub.Bytes())
		f.members[string(m.pub.Address())] = m
	}
	f.vals = types.NewValidatorSet(vs)
	var err error
	if f.ours, err = block.NewValidators(keys); err != nil {
		t.Fatal(err)
	}
	f.header = types.Header{
		Version: cmtversion.Consensus{Block: version.BlockProtocol, App: 1}, ChainID: chainID, Height: height,
		Time: time.Unix(1_700_000_000, 123), LastBlockID: types.BlockID{Hash: bytes.Repeat([]byte{3}, 32), PartSetHeader: types.PartSetHeader{Total: 1, Hash: bytes.Repeat([]byte{4}, 32)}},
		LastCommitHash: bytes.Repeat([]byte{5}, 32), DataHash: types.Txs{}.Hash(),
		ValidatorsHash: f.vals.Hash(), NextValidatorsHash: f.vals.Hash(), ConsensusHash: bytes.Repeat([]byte{6}, 32),
		AppHash: bytes.Repeat([]byte{7}, 32), LastResultsHash: nil, EvidenceHash: nil,
		ProposerAddress: f.vals.Validators[0].Address,
	}
	return f
}

func (f *fixture) commit() *types.Commit {
	hash := f.header.Hash()
	ph := sha256.Sum256(hash)
	c := &types.Commit{Height: f.header.Height, Round: 0, BlockID: types.BlockID{Hash: hash, PartSetHeader: types.PartSetHeader{Total: 1, Hash: ph[:]}}}
	for _, v := range f.vals.Validators {
		c.Signatures = append(c.Signatures, types.CommitSig{BlockIDFlag: types.BlockIDFlagCommit, ValidatorAddress: v.Address, Timestamp: f.header.Time.Add(time.Second)})
	}
	for i := range c.Signatures {
		f.resign(c, i)
	}
	return c
}

func (f *fixture) resign(c *types.Commit, i int) {
	cs := &c.Signatures[i]
	m := f.members[string(cs.ValidatorAddress)]
	if m.priv != nil {
		vote := c.GetVote(int32(i))
		sig, err := m.priv.Sign(types.VoteSignBytes(f.chainID, vote.ToProto()))
		if err != nil {
			panic(err)
		}
		cs.Signature = sig
		return
	}
	cs.Signature = bytes.Clone(m.sig)
}

func comet(chainID string, vals *types.ValidatorSet, h *types.Header, c *types.Commit) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	sh := types.SignedHeader{Header: h, Commit: c}
	return sh.ValidateBasic(chainID) == nil && bytes.Equal(h.ValidatorsHash, vals.Hash()) &&
		types.VerifyCommitLight(chainID, vals, c.BlockID, h.Height, c) == nil
}

func ours(chainID string, vals *block.Validators, h *types.Header, c *types.Commit) bool {
	bh, err := cmtblock.Header(h)
	if err != nil {
		return false
	}
	bc, err := cmtblock.Commit(c)
	if err != nil {
		return false
	}
	_, err = block.VerifySigned([]byte(chainID), &bh, &bc, vals)
	return err == nil
}

func (f *fixture) compare(t *testing.T, name string, c *types.Commit, want *bool) bool {
	t.Helper()
	a, b := comet(f.chainID, f.vals, &f.header, c), ours(f.chainID, f.ours, &f.header, c)
	if a != b {
		t.Errorf("%s: CometBFT %v, block %v", name, a, b)
	}
	if want != nil && a != *want {
		t.Errorf("%s: CometBFT %v, expected %v", name, a, *want)
	}
	return a
}

func ptr(b bool) *bool { return &b }

func realMember(seed byte) member {
	k := ed25519.GenPrivKeyFromSecret([]byte{seed, 1, 2, 3})
	return member{pub: k.PubKey().(ed25519.PubKey), priv: k}
}

func distinct(vs []vec, r *rand.Rand, n int) []vec {
	var out []vec
	seen := map[string]bool{}
	for len(out) < n {
		v := vs[r.IntN(len(vs))]
		if seen[string(v.pk)] {
			continue
		}
		seen[string(v.pk)] = true
		out = append(out, v)
	}
	return out
}

func TestZIP215VectorsSingle(t *testing.T) {
	vs := load(t)
	accepted := 0
	for _, v := range vs {
		f := build(t, "writ-z", []member{{pub: ed25519.PubKey(v.pk), sig: v.sig}}, 7)
		if f.compare(t, "vector single", f.commit(), ptr(true)) {
			accepted++
		}
		c := f.commit()
		c.Signatures[0].Signature[63] |= 0x80
		f.compare(t, "vector single s >= L", c, ptr(false))
		c = f.commit()
		copy(c.Signatures[0].Signature[32:], []byte{0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10})
		f.compare(t, "vector single s = L", c, ptr(false))
		c = f.commit()
		c.Signatures[0].Signature = c.Signatures[0].Signature[:63]
		f.compare(t, "vector single 63 bytes", c, ptr(false))
	}
	t.Logf("%d of %d ZIP-215 vectors accepted by both as a single signature", accepted, len(vs))
}

func TestZIP215VectorsBatch(t *testing.T) {
	vs := load(t)
	r := rand.New(rand.NewPCG(7, 9))
	for _, n := range []int{2, 3, 4, 7} {
		for trial := range 40 {
			k := 1 + r.IntN(n)
			sel := distinct(vs, r, k)
			ms := make([]member, 0, n)
			for i := range n {
				if i < k {
					ms = append(ms, member{pub: ed25519.PubKey(sel[i].pk), sig: sel[i].sig})
				} else {
					ms = append(ms, realMember(byte(trial*8+i)))
				}
			}
			f := build(t, "writ-b", ms, 100+int64(trial))
			f.compare(t, "vector batch all commit", f.commit(), ptr(true))
			c := f.commit()
			c.Signatures[r.IntN(n)].Signature[63] |= 0x80
			f.compare(t, "vector batch one s >= L", c, nil)
			c = f.commit()
			c.Signatures[r.IntN(n)] = types.NewCommitSigAbsent()
			f.compare(t, "vector batch one absent", c, nil)
			c = f.commit()
			c.Signatures[r.IntN(n)].Signature[0] ^= 1
			f.compare(t, "vector batch one flipped", c, nil)
			c = f.commit()
			i := r.IntN(n)
			c.Signatures[i].BlockIDFlag = types.BlockIDFlagNil
			f.resign(c, i)
			f.compare(t, "vector batch one nil", c, nil)
		}
	}
}

func TestInvalidPointKeys(t *testing.T) {
	bad := make([]byte, 32)
	for i := range bad {
		bad[i] = 0xff
	}
	bad[31] = 0x7f
	for _, n := range []int{1, 2, 4} {
		for pos := range n {
			ms := make([]member, 0, n)
			for i := range n {
				if i == pos {
					ms = append(ms, member{pub: ed25519.PubKey(bytes.Clone(bad)), sig: make([]byte, 64)})
				} else {
					ms = append(ms, realMember(byte(40+i)))
				}
			}
			f := build(t, "writ-i", ms, 11)
			c := f.commit()
			f.compare(t, "invalid key signs", c, nil)
			for i := range c.Signatures {
				if bytes.Equal(c.Signatures[i].ValidatorAddress, ed25519.PubKey(bad).Address()) {
					c.Signatures[i] = types.NewCommitSigAbsent()
				}
			}
			f.compare(t, "invalid key absent", c, nil)
		}
	}
}
