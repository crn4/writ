package block

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/crn4/writ/codec"
)

const testChain = "writ-test"

type signer struct {
	keys  []ed25519.PrivateKey
	vals  *Validators
	byKey map[[KeySize]byte]ed25519.PrivateKey
}

func newSigner(t testing.TB, n int, seed byte) *signer {
	t.Helper()
	s := &signer{byKey: map[[KeySize]byte]ed25519.PrivateKey{}}
	pubs := make([][KeySize]byte, n)
	for i := range n {
		sd := sha256.Sum256([]byte{seed, byte(i)})
		k := ed25519.NewKeyFromSeed(sd[:])
		s.keys = append(s.keys, k)
		pubs[i] = [KeySize]byte(k.Public().(ed25519.PublicKey))
		s.byKey[pubs[i]] = k
	}
	v, err := NewValidators(pubs)
	if err != nil {
		t.Fatal(err)
	}
	s.vals = v
	return s
}

func hash32(b byte) []byte { return bytes.Repeat([]byte{b}, HashSize) }

func testHeader(v *Validators, height int64) Header {
	vh := v.Hash()
	return Header{
		Block: Protocol, ChainID: []byte(testChain), Height: height, Time: Time{Seconds: 1_800_000_000, Nanos: 5},
		LastBlock: ID{Hash: hash32(1), Parts: PartSet{Total: 1, Hash: hash32(2)}}, LastCommit: hash32(3), Data: emptyHash[:],
		Validators: vh[:], NextValidators: vh[:], Consensus: hash32(4), AppHash: hash32(5), LastResults: hash32(6),
		Evidence: hash32(7), Proposer: bytes.Repeat([]byte{8}, AddressSize),
	}
}

func (s *signer) commit(h *Header) Commit {
	hash, _ := h.Hash()
	c := Commit{Height: h.Height, Round: 1, BlockID: ID{Hash: hash[:], Parts: PartSet{Total: 1, Hash: hash32(9)}}}
	for i := range s.vals.Len() {
		a := s.vals.addrs[i]
		c.Sigs = append(c.Sigs, Sig{Flag: FlagCommit, Address: a[:], Time: Time{Seconds: h.Time.Seconds + 1, Nanos: uint32(i)}})
	}
	for i := range c.Sigs {
		s.resign(&c, i)
	}
	return c
}

func (s *signer) resign(c *Commit, i int) {
	k := s.byKey[s.vals.keys[i]]
	c.Sigs[i].Signature = ed25519.Sign(k, AppendSignBytes(nil, []byte(testChain), c, c.Sigs[i].Time))
}

func cloneCommit(c *Commit) Commit {
	out := *c
	out.Sigs = make([]Sig, len(c.Sigs))
	for i, s := range c.Sigs {
		s.Address, s.Signature = bytes.Clone(s.Address), bytes.Clone(s.Signature)
		out.Sigs[i] = s
	}
	out.BlockID.Hash = bytes.Clone(c.BlockID.Hash)
	return out
}

func TestVerifySigned(t *testing.T) {
	for _, n := range []int{1, 2, 3, 4, 7} {
		s := newSigner(t, n, byte(n))
		h := testHeader(s.vals, 128)
		good := s.commit(&h)
		other := newSigner(t, n, byte(n)+100)
		for _, c := range []struct {
			name  string
			chain string
			edit  func(h *Header, c *Commit)
			err   error
		}{
			{"valid", testChain, func(*Header, *Commit) {}, nil},
			{"another chain", "writ-other", func(*Header, *Commit) {}, ErrChain},
			{"another chain in the header", testChain, func(h *Header, c *Commit) { h.ChainID = []byte("writ-other") }, ErrChain},
			{"flipped signature", testChain, func(h *Header, c *Commit) { c.Sigs[0].Signature[3] ^= 1 }, ErrSignature},
			{"all absent", testChain, func(h *Header, c *Commit) {
				for i := range c.Sigs {
					c.Sigs[i] = Sig{Flag: FlagAbsent}
				}
			}, ErrQuorum},
			{"all nil", testChain, func(h *Header, c *Commit) {
				for i := range c.Sigs {
					c.Sigs[i].Flag = FlagNil
				}
			}, ErrQuorum},
			{"absent with a signature", testChain, func(h *Header, c *Commit) { c.Sigs[0].Flag = FlagAbsent }, ErrCommit},
			{"unknown flag", testChain, func(h *Header, c *Commit) { c.Sigs[0].Flag = 4 }, ErrCommit},
			{"one fewer", testChain, func(h *Header, c *Commit) { c.Sigs = c.Sigs[:n-1] }, ErrCommit},
			{"one more", testChain, func(h *Header, c *Commit) { c.Sigs = append(c.Sigs, c.Sigs[0]) }, ErrCommit},
			{"rotated", testChain, func(h *Header, c *Commit) { c.Sigs = append(c.Sigs[1:], c.Sigs[0]) }, ErrAddress},
			{"commit height", testChain, func(h *Header, c *Commit) { c.Height++ }, ErrMismatch},
			{"header changed", testChain, func(h *Header, c *Commit) { h.AppHash = hash32(0xaa) }, ErrMismatch},
			{"round", testChain, func(h *Header, c *Commit) { c.Round++ }, ErrSignature},
			{"part set", testChain, func(h *Header, c *Commit) { c.BlockID.Parts.Total++ }, ErrSignature},
			{"signature time", testChain, func(h *Header, c *Commit) { c.Sigs[0].Time.Nanos++ }, ErrSignature},
			{"another set", testChain, func(h *Header, c *Commit) {
				vh := other.vals.Hash()
				h.Validators = vh[:]
				hash, _ := h.Hash()
				c.BlockID.Hash = hash[:]
			}, ErrValidators},
			{"invalid header", testChain, func(h *Header, c *Commit) { h.Proposer = h.Proposer[1:] }, ErrHeader},
			{"zero block id", testChain, func(h *Header, c *Commit) { c.BlockID = ID{} }, ErrCommit},
			{"no signatures", testChain, func(h *Header, c *Commit) { c.Sigs = nil }, ErrCommit},
		} {
			hc, cc := h, cloneCommit(&good)
			c.edit(&hc, &cc)
			want := c.err
			if c.name == "rotated" && n == 1 {
				want = nil
			}
			if _, err := VerifySigned([]byte(c.chain), &hc, &cc, s.vals); !errors.Is(err, want) {
				t.Errorf("%d validators, %s: %v, want %v", n, c.name, err, want)
			}
		}
	}
}

func TestQuorumBoundary(t *testing.T) {
	for n := 1; n <= 7; n++ {
		s := newSigner(t, n, 50+byte(n))
		h := testHeader(s.vals, 7)
		good := s.commit(&h)
		for signed := 0; signed <= n; signed++ {
			c := cloneCommit(&good)
			for i := signed; i < n; i++ {
				if i%2 == 0 {
					c.Sigs[i] = Sig{Flag: FlagAbsent}
				} else {
					c.Sigs[i].Flag = FlagNil
				}
			}
			_, err := VerifySigned([]byte(testChain), &h, &c, s.vals)
			if want := 3*signed > 2*n; (err == nil) != want {
				t.Errorf("%d of %d signed: %v", signed, n, err)
			}
		}
	}
}

func TestEarlyExit(t *testing.T) {
	s := newSigner(t, 4, 60)
	h := testHeader(s.vals, 9)
	c := s.commit(&h)
	c.Sigs[3].Signature[0] ^= 1
	if _, err := VerifySigned([]byte(testChain), &h, &c, s.vals); err != nil {
		t.Fatalf("a bad signature past the quorum: %v", err)
	}
	c.Sigs[2].Signature[0] ^= 1
	if _, err := VerifySigned([]byte(testChain), &h, &c, s.vals); !errors.Is(err, ErrSignature) {
		t.Fatalf("a bad signature inside the quorum: %v", err)
	}
}

func TestVerifyArguments(t *testing.T) {
	s := newSigner(t, 3, 70)
	h := testHeader(s.vals, 300)
	c := s.commit(&h)
	id := c.BlockID
	if err := s.vals.Verify([]byte(testChain), &id, h.Height, &c); err != nil {
		t.Fatal(err)
	}
	if err := s.vals.Verify([]byte(testChain), &id, h.Height+1, &c); !errors.Is(err, ErrMismatch) {
		t.Fatalf("another height: %v", err)
	}
	other := ID{Hash: hash32(0xee), Parts: id.Parts}
	if err := s.vals.Verify([]byte(testChain), &other, h.Height, &c); !errors.Is(err, ErrMismatch) {
		t.Fatalf("another block: %v", err)
	}
	c.BlockID.Parts.Hash = []byte{1, 2, 3}
	id = c.BlockID
	if err := s.vals.Verify([]byte(testChain), &id, h.Height, &c); !errors.Is(err, ErrCommit) {
		t.Fatalf("an odd part set hash: %v", err)
	}
}

func TestValidatorOrder(t *testing.T) {
	s := newSigner(t, 7, 80)
	for i := 1; i < s.vals.Len(); i++ {
		if bytes.Compare(s.vals.addrs[i-1][:], s.vals.addrs[i][:]) >= 0 {
			t.Fatal("validators are not sorted by address")
		}
		if s.vals.addrs[i] != Address(&s.vals.keys[i]) {
			t.Fatal("address does not match the key")
		}
	}
	keys := make([][KeySize]byte, len(s.keys))
	for i := range s.keys {
		keys[len(keys)-1-i] = [KeySize]byte(s.keys[i].Public().(ed25519.PublicKey))
	}
	v, err := NewValidators(keys)
	if err != nil || v.Hash() != s.vals.Hash() {
		t.Fatal("the set hash depends on the input order")
	}
}

func naiveRoot(leaves [][]byte) [HashSize]byte {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return sha256.Sum256(append([]byte{0}, leaves[0]...))
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	l, r := naiveRoot(leaves[:k]), naiveRoot(leaves[k:])
	return sha256.Sum256(append(append([]byte{1}, l[:]...), r[:]...))
}

func TestMerkle(t *testing.T) {
	for n := range 40 {
		var raw [][]byte
		var leaves [][HashSize]byte
		for i := range n {
			b := []byte{byte(i), byte(n)}
			raw = append(raw, b)
			leaves = append(leaves, sha256.Sum256(append([]byte{0}, b...)))
		}
		if got, want := merkleRoot(leaves), naiveRoot(raw); got != want {
			t.Fatalf("%d leaves", n)
		}
		txs := raw
		hashes := make([][]byte, len(txs))
		for i := range txs {
			s := sha256.Sum256(txs[i])
			hashes[i] = s[:]
		}
		if DataHash(txs) != naiveRoot(hashes) {
			t.Fatalf("data hash of %d transactions", n)
		}
	}
}

func TestKnownHashes(t *testing.T) {
	s := newSigner(t, 4, 1)
	h := testHeader(s.vals, 16384)
	got, ok := h.Hash()
	vh := s.vals.Hash()
	for _, c := range []struct {
		name string
		got  []byte
		want string
	}{
		{"validator set", vh[:], knownSet},
		{"header", got[:], knownHeader},
		{"empty data", emptyHash[:], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
	} {
		if !ok || hex.EncodeToString(c.got) != c.want {
			t.Errorf("%s: %x", c.name, c.got)
		}
	}
	h.Validators = nil
	if _, ok := h.Hash(); ok {
		t.Fatal("a header without validators hashes")
	}
}

const (
	knownSet    = "f2ad2769435d561e32e328c9efd28da17af1014b9854d80c4adf41fb2032cb8a"
	knownHeader = "bf10d3832395a8893e6f785466190706746227adc0758d296387164f174c065c"
)

func TestValidate(t *testing.T) {
	s := newSigner(t, 1, 90)
	base := testHeader(s.vals, 1)
	for _, c := range []struct {
		name string
		edit func(h *Header)
		ok   bool
	}{
		{"valid", func(*Header) {}, true},
		{"block 1 without a parent", func(h *Header) { h.LastBlock, h.LastCommit = ID{}, nil }, true},
		{"empty hashes", func(h *Header) { h.Evidence, h.LastResults, h.Consensus, h.NextValidators = nil, nil, nil, nil }, true},
		{"long app hash", func(h *Header) { h.AppHash = make([]byte, 200) }, true},
		{"protocol", func(h *Header) { h.Block = Protocol + 1 }, false},
		{"height zero", func(h *Header) { h.Height = 0 }, false},
		{"long chain id", func(h *Header) { h.ChainID = make([]byte, MaxChainIDSize+1) }, false},
		{"short parent", func(h *Header) { h.LastBlock.Hash = h.LastBlock.Hash[1:] }, false},
		{"short parts", func(h *Header) { h.LastBlock.Parts.Hash = h.LastBlock.Parts.Hash[1:] }, false},
		{"short data", func(h *Header) { h.Data = h.Data[1:] }, false},
		{"short proposer", func(h *Header) { h.Proposer = h.Proposer[1:] }, false},
		{"short consensus", func(h *Header) { h.Consensus = h.Consensus[1:] }, false},
		{"nanos", func(h *Header) { h.Time.Nanos = nanosPerSecond }, false},
		{"seconds", func(h *Header) { h.Time.Seconds = MaxSeconds + 1 }, false},
	} {
		h := base
		c.edit(&h)
		if (h.Validate() == nil) != c.ok {
			t.Errorf("%s: %v", c.name, h.Validate())
		}
	}
}

func TestWireRoundTrip(t *testing.T) {
	s := newSigner(t, 4, 100)
	h := testHeader(s.vals, 1<<28)
	c := s.commit(&h)
	c.Sigs[1] = Sig{Flag: FlagAbsent}
	c.Sigs[2].Flag = FlagNil
	txs := [][]byte{{1}, {2, 3}, {}}
	enc := AppendRecord(nil, &h, &c, txs)
	d := codec.NewDecoder(enc)
	var r Record
	if err := DecodeRecord(&d, &r, unlimited()); err != nil || d.Done() != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(AppendRecord(nil, &r.Header, &r.Commit, r.Txs), enc) {
		t.Fatal("round trip differs")
	}
	hh, _ := h.Hash()
	if got, _ := r.Header.Hash(); got != hh {
		t.Fatal("the decoded header hashes differently")
	}
	for cut := range len(enc) {
		d := codec.NewDecoder(enc[:cut])
		if DecodeRecord(&d, &r, unlimited()) == nil && d.Done() == nil {
			t.Fatalf("a record cut at %d decodes", cut)
		}
	}
}

func TestWireRejects(t *testing.T) {
	u := codec.AppendUint
	b := codec.AppendBytes
	a := codec.AppendArray
	id := func(dst []byte) []byte { return b(u(b(a(dst, 3), nil), 0), nil) }
	sig := func(dst []byte, items, flag uint64) []byte {
		dst = u(a(dst, items), flag)
		if items == 5 {
			dst = b(u(u(b(dst, make([]byte, 20)), 1), 0), make([]byte, 64))
		}
		return dst
	}
	commit := func(height, round uint64, sigs func([]byte) []byte) []byte {
		return sigs(a(id(u(u(a(nil, 4), height), round)), 1))
	}
	for _, c := range []struct {
		name string
		enc  []byte
		ok   bool
	}{
		{"commit", commit(1, 0, func(d []byte) []byte { return sig(d, 5, 2) }), true},
		{"nil", commit(1, 0, func(d []byte) []byte { return sig(d, 5, 3) }), true},
		{"absent", commit(1, 0, func(d []byte) []byte { return sig(d, 1, 1) }), true},
		{"absent with fields", commit(1, 0, func(d []byte) []byte { return sig(d, 5, 1) }), false},
		{"commit without fields", commit(1, 0, func(d []byte) []byte { return sig(d, 1, 2) }), false},
		{"flag zero", commit(1, 0, func(d []byte) []byte { return sig(d, 5, 0) }), false},
		{"flag four", commit(1, 0, func(d []byte) []byte { return sig(d, 5, 4) }), false},
		{"flag wraps a byte", commit(1, 0, func(d []byte) []byte { return sig(d, 5, 258) }), false},
		{"height above int64", commit(1<<63, 0, func(d []byte) []byte { return sig(d, 1, 1) }), false},
		{"round above int32", commit(1, 1<<31, func(d []byte) []byte { return sig(d, 1, 1) }), false},
		{"round at int32", commit(1, 1<<31-1, func(d []byte) []byte { return sig(d, 1, 1) }), true},
	} {
		d := codec.NewDecoder(c.enc)
		var cm Commit
		err := DecodeCommit(&d, &cm, unlimited())
		if (err == nil && d.Done() == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	s := newSigner(t, 1, 110)
	h := testHeader(s.vals, 5)
	for _, c := range []struct {
		name string
		edit func(h *Header)
	}{
		{"nanos", func(h *Header) { h.Time.Nanos = nanosPerSecond }},
		{"seconds", func(h *Header) { h.Time.Seconds = MaxSeconds + 1 }},
		{"height", func(h *Header) { h.Height = -1 }},
	} {
		hc := h
		c.edit(&hc)
		d := codec.NewDecoder(AppendHeader(nil, &hc))
		var got Header
		if DecodeHeader(&d, &got) == nil {
			t.Errorf("%s decodes", c.name)
		}
	}
}

func FuzzDecodeRecord(f *testing.F) {
	s := newSigner(f, 3, 120)
	h := testHeader(s.vals, 127)
	c := s.commit(&h)
	f.Add(AppendRecord(nil, &h, &c, [][]byte{{1, 2}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		d := codec.NewDecoder(b)
		var r Record
		if DecodeRecord(&d, &r, unlimited()) != nil || d.Done() != nil {
			return
		}
		if !bytes.Equal(AppendRecord(nil, &r.Header, &r.Commit, r.Txs), b) {
			t.Fatal("a decoded record is not canonical")
		}
		_, _ = r.Header.Hash()
		_, _ = VerifySigned(r.Header.ChainID, &r.Header, &r.Commit, s.vals)
	})
}

func TestVerifyAllocs(t *testing.T) {
	for _, n := range []int{1, 4} {
		s := newSigner(t, n, 130)
		h := testHeader(s.vals, 1<<21)
		c := s.commit(&h)
		chain := []byte(testChain)
		if a := testing.AllocsPerRun(50, func() {
			if _, err := VerifySigned(chain, &h, &c, s.vals); err != nil {
				t.Fatal(err)
			}
		}); a > 0 {
			t.Errorf("%d validators: %v allocations per verification", n, a)
		}
	}
}

func benchVerify(b *testing.B, n int) {
	s := newSigner(b, n, 140)
	h := testHeader(s.vals, 1<<21)
	c := s.commit(&h)
	chain := []byte(testChain)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := VerifySigned(chain, &h, &c, s.vals); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify1(b *testing.B) { benchVerify(b, 1) }
func BenchmarkVerify4(b *testing.B) { benchVerify(b, 4) }
func BenchmarkVerify7(b *testing.B) { benchVerify(b, 7) }

func BenchmarkDataHash100(b *testing.B) {
	txs := make([][]byte, 100)
	for i := range txs {
		txs[i] = bytes.Repeat([]byte{byte(i)}, 300)
	}
	b.ReportAllocs()
	for b.Loop() {
		DataHash(txs)
	}
}

func BenchmarkHeaderHash(b *testing.B) {
	s := newSigner(b, 1, 150)
	h := testHeader(s.vals, 1<<21)
	b.ReportAllocs()
	for b.Loop() {
		h.Hash()
	}
}

func BenchmarkDecodeRecord(b *testing.B) {
	s := newSigner(b, 4, 160)
	h := testHeader(s.vals, 1<<21)
	c := s.commit(&h)
	enc := AppendRecord(nil, &h, &c, [][]byte{make([]byte, 300)})
	var r Record
	b.ReportAllocs()
	for b.Loop() {
		d := codec.NewDecoder(enc)
		budget := 1 << 30
		if err := DecodeRecord(&d, &r, &budget); err != nil {
			b.Fatal(err)
		}
	}
}

func unlimited() *int {
	n := 1 << 40
	return &n
}

func TestDecodeBudget(t *testing.T) {
	s := newSigner(t, 1, 170)
	h := testHeader(s.vals, 3)
	c := s.commit(&h)
	enc := AppendRecord(nil, &h, &c, [][]byte{{1}, {2}})
	need := RecordCost + sigCost + 2*txCost
	for _, c := range []struct {
		budget int
		ok     bool
	}{{need, true}, {need - 1, false}, {RecordCost, false}, {0, false}} {
		d := codec.NewDecoder(enc)
		var r Record
		budget := c.budget
		err := DecodeRecord(&d, &r, &budget)
		if (err == nil) != c.ok || err == nil && budget != 0 {
			t.Errorf("budget %d: %v, %d left", c.budget, err, budget)
		}
	}
}
