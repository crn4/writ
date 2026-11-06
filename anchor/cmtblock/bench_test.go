package cmtblock

import (
	"math/rand/v2"
	"testing"

	"github.com/crn4/writ/block"
	"github.com/crn4/writ/codec"
)

func benchFixture(b *testing.B, n int) (*fixture, block.Header, block.Commit) {
	f := newFixture(rand.New(rand.NewPCG(uint64(n), 99)), n)
	h, err := Header(&f.header)
	if err != nil {
		b.Fatal(err)
	}
	c, err := Commit(f.commit)
	if err != nil {
		b.Fatal(err)
	}
	return f, h, c
}

func benchOurs(b *testing.B, n int) {
	f, h, c := benchFixture(b, n)
	chain := []byte(f.chainID)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := block.VerifySigned(chain, &h, &c, f.ours); err != nil {
			b.Fatal(err)
		}
	}
}

func benchComet(b *testing.B, n int) {
	f, _, _ := benchFixture(b, n)
	b.ReportAllocs()
	for b.Loop() {
		if f.commit.ValidateBasic() != nil || f.header.ValidateBasic() != nil {
			b.Fatal("invalid")
		}
		if err := f.vals.VerifyCommitLight(f.chainID, f.commit.BlockID, f.header.Height, f.commit); err != nil {
			b.Fatal(err)
		}
		_ = f.header.Hash()
	}
}

func BenchmarkVerifyOurs1(b *testing.B)  { benchOurs(b, 1) }
func BenchmarkVerifyOurs4(b *testing.B)  { benchOurs(b, 4) }
func BenchmarkVerifyComet1(b *testing.B) { benchComet(b, 1) }
func BenchmarkVerifyComet4(b *testing.B) { benchComet(b, 4) }

func BenchmarkDecodeAndVerify4(b *testing.B) {
	f, _, _ := benchFixture(b, 4)
	rec, err := AppendRecord(nil, &f.header, f.commit, f.txs)
	if err != nil {
		b.Fatal(err)
	}
	chain := []byte(f.chainID)
	var r block.Record
	b.ReportAllocs()
	for b.Loop() {
		d := codec.NewDecoder(rec)
		budget := 1 << 30
		if err := block.DecodeRecord(&d, &r, &budget); err != nil {
			b.Fatal(err)
		}
		if _, err := block.VerifySigned(chain, &r.Header, &r.Commit, f.ours); err != nil {
			b.Fatal(err)
		}
	}
}
