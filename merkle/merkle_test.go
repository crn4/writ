package merkle

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/rand/v2"
	"testing"
)

func leaf(v uint64) Hash {
	var b [9]byte
	binary.BigEndian.PutUint64(b[1:], v)
	return sha256.Sum256(b[:])
}

func referenceRoot(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return sha256.Sum256(nil)
	case 1:
		return leaves[0]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	l, r := referenceRoot(leaves[:k]), referenceRoot(leaves[k:])
	return hashNode(&l, &r)
}

func TestEmptyRoot(t *testing.T) {
	var tr Tree
	if tr.Root() != sha256.Sum256(nil) {
		t.Fatal("empty tree root must be SHA-256 of empty input")
	}
}

func TestAppendMatchesReference(t *testing.T) {
	var tr Tree
	var leaves []Hash
	for n := range 300 {
		l := leaf(uint64(n))
		tr.Append(l)
		leaves = append(leaves, l)
		if tr.Root() != referenceRoot(leaves) {
			t.Fatalf("root mismatch at n=%d", n+1)
		}
	}
}

func TestRandomUpdatesMatchReference(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var tr Tree
	var leaves []Hash
	for step := range 2000 {
		switch {
		case len(leaves) == 0 || rng.IntN(3) == 0:
			for range rng.IntN(5) + 1 {
				l := leaf(rng.Uint64())
				tr.Append(l)
				leaves = append(leaves, l)
			}
		default:
			for range rng.IntN(8) + 1 {
				i := rng.IntN(len(leaves))
				l := leaf(rng.Uint64())
				tr.Set(uint32(i), l)
				leaves[i] = l
			}
		}
		if rng.IntN(4) == 0 || step == 1999 {
			if tr.Root() != referenceRoot(leaves) {
				t.Fatalf("root mismatch at step %d, n=%d", step, len(leaves))
			}
		}
	}
}

func TestRootIsCached(t *testing.T) {
	var tr Tree
	tr.Append(leaf(1))
	tr.Append(leaf(2))
	r := tr.Root()
	if n := testing.AllocsPerRun(100, func() { _ = tr.Root() }); n != 0 || tr.Root() != r {
		t.Fatalf("cached root allocs = %v", n)
	}
}

func build(n int) *Tree {
	var tr Tree
	for i := range n {
		tr.Append(leaf(uint64(i)))
	}
	tr.Root()
	return &tr
}

func benchmarkDirty(b *testing.B, n, dirty int) {
	tr := build(n)
	rng := rand.New(rand.NewPCG(3, 4))
	idx := make([]uint32, dirty)
	for i := range idx {
		idx[i] = uint32(rng.IntN(n))
	}
	l := leaf(42)
	b.ReportAllocs()
	for b.Loop() {
		for _, i := range idx {
			tr.Set(i, l)
		}
		tr.Root()
	}
}

func BenchmarkDirty1of1M(b *testing.B)    { benchmarkDirty(b, 1<<20, 1) }
func BenchmarkDirty100of1M(b *testing.B)  { benchmarkDirty(b, 1<<20, 100) }
func BenchmarkDirty1000of1M(b *testing.B) { benchmarkDirty(b, 1<<20, 1000) }
func BenchmarkDirty100of10K(b *testing.B) { benchmarkDirty(b, 10_000, 100) }

func BenchmarkAppend(b *testing.B) {
	tr := build(1 << 20)
	l := leaf(7)
	b.ReportAllocs()
	for b.Loop() {
		tr.Append(l)
		tr.Root()
	}
}

func BenchmarkBuild1M(b *testing.B) {
	for b.Loop() {
		build(1 << 20)
	}
}

func TestRFC6962Vectors(t *testing.T) {
	inputs := []string{"", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"}
	roots := []string{
		"6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
		"fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
		"aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
		"d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
		"4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
		"76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
		"ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
		"5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
	}
	var tr Tree
	for i, in := range inputs {
		data, _ := hex.DecodeString(in)
		tr.Append(sha256.Sum256(append([]byte{0x00}, data...)))
		if got := tr.Root(); hex.EncodeToString(got[:]) != roots[i] {
			t.Fatalf("%d leaves: root %x, want %s", i+1, got, roots[i])
		}
	}
}

func TestSetOutOfRangePanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Set beyond Len must panic")
		}
	}()
	var tr Tree
	tr.Append(leaf(1))
	tr.Set(1, leaf(2))
}

func TestCollapseMatchesReference(t *testing.T) {
	for n := range 300 {
		leaves := make([]Hash, n)
		for i := range leaves {
			leaves[i] = leaf(uint64(i))
		}
		want := referenceRoot(leaves)
		if got := Collapse(append([]Hash(nil), leaves...)); got != want {
			t.Fatalf("%d leaves: root differs from the reference", n)
		}
		for log := range 5 {
			size := 1 << log
			var chunks []Hash
			for lo := 0; lo < n; lo += size {
				chunks = append(chunks, Collapse(append([]Hash(nil), leaves[lo:min(lo+size, n)]...)))
			}
			if got := Collapse(chunks); got != want {
				t.Fatalf("%d leaves in chunks of %d: root differs from the reference", n, size)
			}
		}
	}
}
