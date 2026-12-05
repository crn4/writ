package prefix

import (
	"math/rand/v2"
	"net/netip"
	"testing"

	"github.com/crn4/writ/op"
)

func pfx(s string) op.Prefix {
	p := netip.MustParsePrefix(s)
	var o op.Prefix
	if p.Addr().Is4() {
		a := p.Addr().As4()
		copy(o.Addr[:], a[:])
		o.Size = 4
	} else {
		o.Addr = p.Addr().As16()
		o.Size = 16
	}
	o.Bits = uint8(p.Bits())
	return o
}

func addr(s string) [16]byte { return netip.MustParseAddr(s).As16() }

func TestLookup(t *testing.T) {
	tr := New()
	for i, p := range []string{"0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.3/32", "192.168.1.0/24", "2001:db8::/32", "2001:db8:1::/48", "::/0"} {
		tr.Insert(pfx(p), int32(i))
	}
	for _, c := range []struct {
		addr string
		want int32
	}{
		{"8.8.8.8", 0}, {"10.9.9.9", 1}, {"10.1.9.9", 2}, {"10.1.2.3", 3}, {"10.1.2.4", 2}, {"192.168.1.200", 4}, {"192.168.2.1", 0},
		{"2001:db8:2::1", 5}, {"2001:db8:1::1", 6}, {"2001:db9::1", 7}, {"::ffff:10.1.2.3", 3},
	} {
		a := addr(c.addr)
		if got, ok := tr.Lookup(&a); !ok || got != c.want {
			t.Errorf("%s: %d %v, want %d", c.addr, got, ok, c.want)
		}
	}
	empty := New()
	empty.Insert(pfx("10.0.0.0/8"), 0)
	for _, s := range []string{"11.0.0.1", "::1", "10::1"} {
		a := addr(s)
		if _, ok := empty.Lookup(&a); ok {
			t.Errorf("%s matched", s)
		}
	}
	v6 := New()
	v6.Insert(pfx("::/0"), 0)
	if a := addr("10.0.0.1"); func() bool { _, ok := v6.Lookup(&a); return ok }() {
		t.Error("an IPv4 address matched ::/0")
	}
}

func linear(ps []op.Prefix, a *[16]byte) (int32, bool) {
	best, bits := int32(none), -1
	for i := range ps {
		p := &ps[i]
		key := a[:]
		if mapped(a) {
			if p.Size != 4 {
				continue
			}
			key = a[12:]
		} else if p.Size != 16 {
			continue
		}
		match := true
		for j := range int(p.Bits) {
			if bit(key, j) != bit(p.Addr[:p.Size], j) {
				match = false
				break
			}
		}
		if match && int(p.Bits) > bits {
			best, bits = int32(i), int(p.Bits)
		}
	}
	return best, best != none
}

func random(r *rand.Rand, n int) []op.Prefix {
	ps := make([]op.Prefix, 0, n)
	seen := map[op.Prefix]bool{}
	for len(ps) < n {
		var p op.Prefix
		if r.IntN(2) == 0 {
			p.Size, p.Bits = 4, uint8(r.IntN(33))
		} else {
			p.Size, p.Bits = 16, uint8(r.IntN(129))
		}
		for i := range int(p.Size) {
			p.Addr[i] = byte(r.IntN(4))
		}
		for i := int(p.Bits); i < 8*int(p.Size); i++ {
			p.Addr[i>>3] &^= 1 << (7 - i&7)
		}
		if !seen[p] {
			seen[p] = true
			ps = append(ps, p)
		}
	}
	return ps
}

func randomAddr(r *rand.Rand) [16]byte {
	var a [16]byte
	if r.IntN(2) == 0 {
		a[10], a[11] = 0xff, 0xff
		for i := 12; i < 16; i++ {
			a[i] = byte(r.IntN(4))
		}
		return a
	}
	for i := range a {
		a[i] = byte(r.IntN(4))
	}
	return a
}

func TestAgainstLinear(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for range 50 {
		ps := random(r, 1+r.IntN(40))
		tr := New()
		for i, p := range ps {
			tr.Insert(p, int32(i))
		}
		for range 200 {
			a := randomAddr(r)
			got, ok := tr.Lookup(&a)
			want, wok := linear(ps, &a)
			if ok != wok || got != want {
				t.Fatalf("%x: trie %d %v, linear %d %v", a, got, ok, want, wok)
			}
		}
	}
}

func FuzzLookup(f *testing.F) {
	f.Add(uint64(1), []byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, seed uint64, a []byte) {
		r := rand.New(rand.NewPCG(seed, seed))
		ps := random(r, 1+r.IntN(30))
		tr := New()
		for i, p := range ps {
			tr.Insert(p, int32(i))
		}
		var x [16]byte
		copy(x[:], a)
		got, ok := tr.Lookup(&x)
		want, wok := linear(ps, &x)
		if ok != wok || got != want {
			t.Fatalf("%x: trie %d %v, linear %d %v", x, got, ok, want, wok)
		}
	})
}

func TestInsertRefusesInvalid(t *testing.T) {
	tr := New()
	for _, p := range []op.Prefix{{}, {Size: 4, Bits: 33}, {Size: 16, Bits: 129}, {Size: 8, Bits: 1}} {
		if tr.Insert(p, 1) {
			t.Errorf("%+v inserted", p)
		}
	}
	a := addr("::1")
	if _, ok := tr.Lookup(&a); ok || tr.Len() != 2 {
		t.Fatal("an invalid prefix changed the trie")
	}
}

func TestLookupAllocs(t *testing.T) {
	tr := New()
	tr.Insert(pfx("10.0.0.0/8"), 0)
	a := addr("10.1.1.1")
	if n := testing.AllocsPerRun(100, func() { tr.Lookup(&a) }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func BenchmarkBuild256(b *testing.B) {
	ps := random(rand.New(rand.NewPCG(5, 6)), 256)
	b.ReportAllocs()
	for b.Loop() {
		tr := New()
		for i, p := range ps {
			tr.Insert(p, int32(i))
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	r := rand.New(rand.NewPCG(3, 4))
	ps := random(r, 256)
	tr := New()
	for i, p := range ps {
		tr.Insert(p, int32(i))
	}
	addrs := make([][16]byte, 1024)
	for i := range addrs {
		addrs[i] = randomAddr(r)
	}
	b.Run("trie", func(b *testing.B) {
		i := 0
		for b.Loop() {
			tr.Lookup(&addrs[i&1023])
			i++
		}
	})
	b.Run("linear", func(b *testing.B) {
		i := 0
		for b.Loop() {
			linear(ps, &addrs[i&1023])
			i++
		}
	})
}
