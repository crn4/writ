package dataplane

import (
	"errors"
	"math/big"
	"net/netip"
	"slices"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func pfx(s string) op.Prefix {
	p := netip.MustParsePrefix(s)
	var o op.Prefix
	if p.Addr().Is4() {
		a := p.Addr().As4()
		copy(o.Addr[:], a[:])
		o.Size = 4
	} else {
		o.Addr, o.Size = p.Addr().As16(), 16
	}
	o.Bits = uint8(p.Bits())
	return o
}

func TestCheckChoice(t *testing.T) {
	net := params.ULA{0xfd, 1, 2, 3, 4, 5}
	a, b := op.KeyID{1}, op.KeyID{2}
	one := func(p string) []Choice { return []Choice{{a, pfx(p)}} }
	for _, c := range []struct {
		name   string
		choice []Choice
		ok     bool
	}{
		{"empty", nil, true},
		{"v4", one("10.1.0.0/16"), true},
		{"v6", one("2001:db8::/32"), true},
		{"two gateways disjoint", []Choice{{a, pfx("10.1.0.0/16")}, {b, pfx("10.2.0.0/16")}}, true},
		{"wide without reserved", one("64.0.0.0/3"), true},
		{"half of the space", one("128.0.0.0/1"), false},
		{"v4 default", one("0.0.0.0/0"), false},
		{"v6 default", one("::/0"), false},
		{"host bits", []Choice{{a, op.Prefix{Addr: [16]byte{10, 1, 0, 1}, Size: 4, Bits: 16}}}, false},
		{"v4 bytes past the size", []Choice{{a, op.Prefix{Addr: [16]byte{10, 4: 1}, Size: 4, Bits: 8}}}, false},
		{"bad size", []Choice{{a, op.Prefix{Size: 8, Bits: 8}}}, false},
		{"too long", []Choice{{a, op.Prefix{Size: 4, Bits: 33}}}, false},
		{"no gateway", []Choice{{op.KeyID{}, pfx("10.1.0.0/16")}}, false},
		{"network inside", one("fd01:203:405:1::/64"), false},
		{"network containing", one("fd00::/8"), false},
		{"cgnat", one("100.64.0.0/16"), false},
		{"containing cgnat", one("100.0.0.0/8"), false},
		{"loopback", one("127.0.0.0/8"), false},
		{"multicast v4", one("239.1.0.0/16"), false},
		{"link-local v4", one("169.254.1.0/24"), false},
		{"multicast v6", one("ff02::/16"), false},
		{"link-local v6", one("fe80::/64"), false},
		{"this network", one("0.0.0.0/8"), false},
		{"class e", one("240.0.0.0/8"), false},
		{"limited broadcast", one("255.255.255.255/32"), false},
		{"mapped v6", one("::ffff:0:0/96"), false},
		{"wide v6 containing mapped", one("::/1"), false},
		{"duplicate", []Choice{{a, pfx("10.1.0.0/16")}, {a, pfx("10.1.0.0/16")}}, false},
		{"nested same gateway", []Choice{{a, pfx("10.0.0.0/8")}, {a, pfx("10.1.0.0/16")}}, false},
		{"nested two gateways", []Choice{{a, pfx("10.1.2.0/24")}, {b, pfx("10.0.0.0/8")}}, false},
		{"exit", []Choice{{a, pfx("0.0.0.0/0")}, {a, pfx("::/0")}}, true},
		{"exit in the other order", []Choice{{a, pfx("::/0")}, {a, pfx("0.0.0.0/0")}}, true},
		{"exit through two gateways", []Choice{{a, pfx("0.0.0.0/0")}, {b, pfx("::/0")}}, false},
		{"exit of one family", one("0.0.0.0/0"), false},
		{"exit with another route", []Choice{{a, pfx("0.0.0.0/0")}, {a, pfx("::/0")}, {b, pfx("10.1.0.0/16")}}, false},
		{"two IPv4 defaults", []Choice{{a, pfx("0.0.0.0/0")}, {a, pfx("0.0.0.0/0")}}, false},
		{"overlap far apart in order", []Choice{{a, pfx("10.0.0.0/8")}, {b, pfx("11.0.0.0/8")}, {b, pfx("10.200.0.0/16")}}, false},
	} {
		err := CheckChoice(net, c.choice, 4)
		if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrChoice) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if CheckChoice(net, []Choice{{a, pfx("10.1.0.0/16")}, {a, pfx("10.2.0.0/16")}}, 1) == nil {
		t.Error("more entries than the limit")
	}
}

func TestChoiceStateNames(t *testing.T) {
	seen := map[string]bool{}
	for s := ChoiceInForce; s <= ChoiceNoAllow; s++ {
		name := s.String()
		if name == "unknown" || seen[name] {
			t.Fatalf("state %d: %q", s, name)
		}
		seen[name] = true
	}
	if (ChoiceNoAllow + 1).String() != "unknown" {
		t.Fatal("a state past the last has a name")
	}
}

func span(p op.Prefix) (lo, hi *big.Int) {
	a := netip.PrefixFrom(NetPrefix(p).Addr(), 0).Addr().AsSlice()
	lo = new(big.Int).SetBytes(a)
	size := new(big.Int).Lsh(big.NewInt(1), uint(8*int(p.Size)-int(p.Bits)))
	return lo, new(big.Int).Sub(new(big.Int).Add(lo, size), big.NewInt(1))
}

func covers(ps []op.Prefix, size uint8, x *big.Int) bool {
	for _, p := range ps {
		if p.Size != size {
			continue
		}
		lo, hi := span(p)
		if lo.Cmp(x) <= 0 && x.Cmp(hi) <= 0 {
			return true
		}
	}
	return false
}

func TestRoutable(t *testing.T) {
	ula := params.ULA{0xfd, 1, 2, 3, 4, 5}
	nw := network(ula)
	ex := excluded(&nw)
	v4 := []string{"1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/3", "96.0.0.0/6", "100.0.0.0/10",
		"100.128.0.0/9", "101.0.0.0/8", "102.0.0.0/7", "104.0.0.0/5", "112.0.0.0/5", "120.0.0.0/6", "124.0.0.0/7", "126.0.0.0/8", "128.0.0.0/3",
		"160.0.0.0/5", "168.0.0.0/8", "169.0.0.0/9", "169.128.0.0/10", "169.192.0.0/11", "169.224.0.0/12", "169.240.0.0/13", "169.248.0.0/14",
		"169.252.0.0/15", "169.255.0.0/16", "170.0.0.0/7", "172.0.0.0/6", "176.0.0.0/4", "192.0.0.0/3"}
	var want []op.Prefix
	for _, s := range v4 {
		want = append(want, pfx(s))
	}
	if got := Routable(ula, pfx("0.0.0.0/0")); !slices.Equal(got, want) {
		t.Fatalf("IPv4 default: %v", got)
	}
	six := Routable(ula, pfx("::/0"))
	for _, s := range []string{"::2/127", "::fffe:0:0/96", "::1:0:0:0/80", "2000::/3", "fc00::/8", "fd00::/16", "fd01:203:404::/48", "fd01:203:406::/47", "fe00::/9", "fec0::/10"} {
		if !slices.Contains(six, pfx(s)) {
			t.Errorf("IPv6 default misses %s", s)
		}
	}
	if len(six) != 188 {
		t.Errorf("IPv6 default: %d prefixes", len(six))
	}
	if !slices.Equal(Routable(ula, pfx("::/0")), six) {
		t.Fatal("two computations differ")
	}
	for _, c := range []struct {
		name  string
		route string
		want  []string
	}{
		{"untouched", "10.1.0.0/16", []string{"10.1.0.0/16"}},
		{"untouched v6", "2001:db8::/32", []string{"2001:db8::/32"}},
		{"inside cgnat", "100.64.1.0/24", nil},
		{"the network", "fd01:203:405::/48", nil},
		{"inside the network", "fd01:203:405:7::/64", nil},
		{"loopback", "127.0.0.0/8", nil},
		{"around loopback", "126.0.0.0/7", []string{"126.0.0.0/8"}},
		{"around class e and broadcast", "224.0.0.0/3", nil},
		{"wide", "64.0.0.0/2", []string{"64.0.0.0/3", "96.0.0.0/6", "100.0.0.0/10", "100.128.0.0/9", "101.0.0.0/8", "102.0.0.0/7", "104.0.0.0/5", "112.0.0.0/5", "120.0.0.0/6", "124.0.0.0/7", "126.0.0.0/8"}},
	} {
		var w []op.Prefix
		for _, s := range c.want {
			w = append(w, pfx(s))
		}
		if got := Routable(ula, pfx(c.route)); !slices.Equal(got, w) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	for _, all := range [][]op.Prefix{want, six} {
		size := all[0].Size
		measure := new(big.Int)
		for i, p := range all {
			if !canonical(&p) || p.Size != size {
				t.Fatalf("%v: not canonical", p)
			}
			if i > 0 && comparePrefix(&all[i-1], &p) >= 0 {
				t.Fatalf("%v after %v", p, all[i-1])
			}
			for j := range all[:i] {
				if _, ok := access.Overlap(&all[j], &p); ok {
					t.Fatalf("%v overlaps %v", p, all[j])
				}
			}
			for k := range ex {
				if _, ok := access.Overlap(&ex[k], &p); ok {
					t.Fatalf("%v overlaps the excluded %v", p, ex[k])
				}
			}
			if i > 0 && all[i-1].Bits == p.Bits {
				parent := all[i-1]
				parent.Bits--
				if canonical(&parent) {
					if _, ok := access.Overlap(&parent, &p); ok {
						t.Fatalf("%v and %v are one %v", all[i-1], p, parent)
					}
				}
			}
			lo, hi := span(p)
			measure.Add(measure, new(big.Int).Add(new(big.Int).Sub(hi, lo), big.NewInt(1)))
		}
		var cut []op.Prefix
		for _, x := range ex {
			if x.Size == size && !slices.ContainsFunc(ex, func(y op.Prefix) bool { return y != x && inside(&x, &y) }) {
				cut = append(cut, x)
			}
		}
		for _, x := range cut {
			lo, hi := span(x)
			measure.Add(measure, new(big.Int).Add(new(big.Int).Sub(hi, lo), big.NewInt(1)))
			for _, a := range []*big.Int{new(big.Int).Sub(lo, big.NewInt(1)), lo, hi, new(big.Int).Add(hi, big.NewInt(1))} {
				if a.Sign() < 0 || a.BitLen() > 8*int(size) {
					continue
				}
				if covers(all, size, a) == covers(cut, size, a) {
					t.Errorf("address %x: routable %v, excluded %v", a, covers(all, size, a), covers(cut, size, a))
				}
			}
		}
		if total := new(big.Int).Lsh(big.NewInt(1), uint(8*int(size))); measure.Cmp(total) != 0 {
			t.Errorf("size %d: routable and excluded cover %v of %v", size, measure, total)
		}
	}
}

func TestViaRefusesExcludedUnderAnExit(t *testing.T) {
	ula := params.ULA{0xfd, 1, 2, 3, 4, 5}
	c := &Config{Self: 1, Network: ula, Peers: []Peer{{Node: 2, Routes: slices.Concat(Routable(ula, pfx("0.0.0.0/0")), Routable(ula, pfx("::/0")))}}}
	c.Index()
	for _, x := range []struct {
		addr string
		ok   bool
	}{
		{"8.8.8.8", true},
		{"2001:db8::1", true},
		{"100.64.0.9", false},
		{"127.0.0.1", false},
		{"169.254.1.1", false},
		{"224.0.0.251", false},
		{"255.255.255.255", false},
		{"fd01:203:405::9", false},
		{"fe80::1", false},
		{"ff02::1", false},
		{"::1", false},
	} {
		a := netip.MustParseAddr(x.addr).As16()
		if _, _, ok := c.Via(&a); ok != x.ok {
			t.Errorf("via %s: %v", x.addr, ok)
		}
	}
}

func BenchmarkViaExit(b *testing.B) {
	ula := params.ULA{0xfd, 1, 2, 3, 4, 5}
	c := &Config{Self: 1, Network: ula, Peers: []Peer{{Node: 2, Routes: slices.Concat(Routable(ula, pfx("0.0.0.0/0")), Routable(ula, pfx("::/0")))}}}
	c.Index()
	addrs := [][16]byte{netip.MustParseAddr("8.8.8.8").As16(), netip.MustParseAddr("2001:db8::1").As16(), netip.MustParseAddr("169.255.1.1").As16()}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if _, _, ok := c.Via(&addrs[i%len(addrs)]); !ok {
			b.Fatal("not routed")
		}
	}
}
