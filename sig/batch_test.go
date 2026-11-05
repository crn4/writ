package sig

import (
	"encoding/hex"
	"testing"

	"github.com/hdevalence/ed25519consensus"
)

type signed struct {
	alg Alg
	key []byte
	msg []byte
	sig Signature
}

func edSigned(t testing.TB, n int, bad ...int) []signed {
	t.Helper()
	out := make([]signed, n)
	for i := range out {
		pub, priv := ed25519Pair(t)
		msg := []byte{'m', byte(i), byte(i >> 8)}
		out[i] = signed{alg: Ed25519, key: pub.AppendBytes(nil), msg: msg, sig: signEd25519(priv, msg)}
	}
	for _, i := range bad {
		out[i].sig[5] ^= 1
	}
	return out
}

func p256Signed(t testing.TB, msg []byte, bad bool) signed {
	t.Helper()
	pub, priv := p256Pair(t)
	s := signed{alg: P256, key: pub.AppendBytes(nil), msg: msg, sig: signP256(t, priv, msg, false)}
	if bad {
		s.msg = append([]byte(nil), msg...)
		s.msg[0] ^= 1
	}
	return s
}

func smallOrder(t testing.TB) signed {
	t.Helper()
	key, _ := hex.DecodeString("0100000000000000000000000000000000000000000000000000000000000000")
	var s Signature
	copy(s[:], key)
	return signed{alg: Ed25519, key: key, msg: []byte("anything"), sig: s}
}

func individually(entries []signed) []bool {
	out := make([]bool, len(entries))
	for i, e := range entries {
		pub, err := ParsePublicKey(e.alg, e.key)
		out[i] = err == nil && pub.Verify(e.msg, &e.sig)
	}
	return out
}

func run(b *Batch, entries []signed) bool {
	for i := range entries {
		b.Add(entries[i].alg, entries[i].key, entries[i].msg, &entries[i].sig)
	}
	return b.Verify()
}

func TestBatch(t *testing.T) {
	cases := []struct {
		name    string
		entries func(t *testing.T) []signed
		all     bool
	}{
		{"all valid", func(t *testing.T) []signed { return edSigned(t, 8) }, true},
		{"one bad in the middle", func(t *testing.T) []signed { return edSigned(t, 9, 4) }, false},
		{"all bad", func(t *testing.T) []signed { return edSigned(t, 5, 0, 1, 2, 3, 4) }, false},
		{"one valid", func(t *testing.T) []signed { return edSigned(t, 1) }, true},
		{"one bad", func(t *testing.T) []signed { return edSigned(t, 1, 0) }, false},
		{"empty", func(t *testing.T) []signed { return nil }, true},
		{"mixed valid", func(t *testing.T) []signed {
			return append(edSigned(t, 4), p256Signed(t, []byte("p1"), false), p256Signed(t, []byte("p2"), false))
		}, true},
		{"mixed with a bad P-256", func(t *testing.T) []signed {
			e := edSigned(t, 4)
			return append(e[:2], append([]signed{p256Signed(t, []byte("p1"), true)}, e[2:]...)...)
		}, false},
		{"mixed with a bad Ed25519", func(t *testing.T) []signed {
			return append(edSigned(t, 4, 1), p256Signed(t, []byte("p1"), false))
		}, false},
		{"P-256 only", func(t *testing.T) []signed {
			return []signed{p256Signed(t, []byte("p1"), false), p256Signed(t, []byte("p2"), true)}
		}, false},
		{"a small-order key among valid ones", func(t *testing.T) []signed {
			return append(edSigned(t, 3), smallOrder(t))
		}, false},
		{"a malformed key", func(t *testing.T) []signed {
			e := edSigned(t, 3)
			e[1].key = e[1].key[:31]
			return e
		}, false},
		{"an unknown algorithm", func(t *testing.T) []signed {
			e := edSigned(t, 3)
			e[2].alg = 9
			return e
		}, false},
		{"a P-256 key as Ed25519", func(t *testing.T) []signed {
			p := p256Signed(t, []byte("p1"), false)
			p.alg = Ed25519
			return append(edSigned(t, 2), p)
		}, false},
	}
	var b Batch
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries := tc.entries(t)
			b.Reset()
			if got := run(&b, entries); got != tc.all {
				t.Fatalf("all valid: got %v, want %v", got, tc.all)
			}
			if b.Len() != len(entries) {
				t.Fatalf("%d entries, want %d", b.Len(), len(entries))
			}
			for i, want := range individually(entries) {
				if b.Valid(i) != want {
					t.Fatalf("entry %d: got %v, want %v", i, b.Valid(i), want)
				}
			}
		})
	}
}

func TestBatchReuse(t *testing.T) {
	var b Batch
	bad := edSigned(t, 6, 2)
	good := edSigned(t, 3)
	if run(&b, bad) {
		t.Fatal("a bad batch passed")
	}
	b.Reset()
	if b.Len() != 0 || !run(&b, good) || b.Len() != 3 {
		t.Fatal("a reset batch kept old entries")
	}
	b.Reset()
	if !b.Verify() || b.Len() != 0 {
		t.Fatal("an empty batch after reset")
	}
	if run(&b, bad[2:3]) {
		t.Fatal("a bad entry after reset passed")
	}
}

func TestBatchNoAllocs(t *testing.T) {
	entries := edSigned(t, 64)
	var b Batch
	run(&b, entries)
	b.Reset()
	if n := testing.AllocsPerRun(50, func() {
		for i := range entries {
			b.Add(entries[i].alg, entries[i].key, entries[i].msg, &entries[i].sig)
		}
		b.Reset()
	}); n != 0 {
		t.Fatalf("%v allocations adding and resetting", n)
	}
	one := entries[:1]
	run(&b, one)
	if n := testing.AllocsPerRun(50, func() {
		b.Reset()
		run(&b, one)
	}); n != 0 {
		t.Fatalf("%v allocations verifying one entry", n)
	}
}

func FuzzBatch(f *testing.F) {
	entries := edSigned(f, 6)
	p := p256Signed(f, []byte("p1"), false)
	so := smallOrder(f)
	f.Add(uint64(0), uint64(0), uint8(6))
	f.Add(uint64(1<<3), uint64(0), uint8(6))
	f.Add(uint64(0), uint64(1<<2), uint8(6))
	f.Add(uint64(1<<20), uint64(0), uint8(0))
	f.Fuzz(func(t *testing.T, flips, kinds uint64, n uint8) {
		pool := make([]signed, 0, 8)
		for i := range int(n % 9) {
			var e signed
			switch (kinds >> (2 * i)) & 3 {
			case 1:
				e = p
			case 2:
				e = so
			default:
				e = entries[i%len(entries)]
			}
			if flips>>i&1 == 1 {
				e.sig[i%SignatureSize] ^= 1
			}
			if flips>>(i+16)&1 == 1 {
				e.msg = append([]byte{1}, e.msg...)
			}
			pool = append(pool, e)
		}
		var b Batch
		all := run(&b, pool)
		want := individually(pool)
		every := true
		for i, w := range want {
			every = every && w
			if b.Valid(i) != w {
				t.Fatalf("entry %d: batch %v, individually %v", i, b.Valid(i), w)
			}
		}
		if all != every {
			t.Fatalf("all valid: batch %v, individually %v", all, every)
		}
	})
}

func BenchmarkBatch256(b *testing.B) {
	entries := edSigned(b, 256)
	var batch Batch
	b.ReportAllocs()
	for b.Loop() {
		batch.Reset()
		if !run(&batch, entries) {
			b.Fatal("rejected")
		}
	}
}

func BenchmarkBatch256OneBad(b *testing.B) {
	entries := edSigned(b, 256)
	entries[128].msg = append([]byte{1}, entries[128].msg...)
	var batch Batch
	b.ReportAllocs()
	for b.Loop() {
		batch.Reset()
		if run(&batch, entries) {
			b.Fatal("accepted")
		}
	}
}

func BenchmarkBatchLibrary256(b *testing.B) {
	entries := edSigned(b, 256)
	b.ReportAllocs()
	for b.Loop() {
		v := ed25519consensus.NewPreallocatedBatchVerifier(len(entries))
		for i := range entries {
			v.Add(entries[i].key, entries[i].msg, entries[i].sig[:])
		}
		if !v.Verify() {
			b.Fatal("rejected")
		}
	}
}
