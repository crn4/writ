package access

import (
	"testing"

	"github.com/crn4/writ/op"
)

func v4(a, b, c, d byte, bits uint8) op.Prefix {
	return op.Prefix{Addr: [16]byte{a, b, c, d}, Size: 4, Bits: bits}
}

func v6(a, b byte, bits uint8) op.Prefix {
	return op.Prefix{Addr: [16]byte{a, b}, Size: 16, Bits: bits}
}

func TestOverlap(t *testing.T) {
	for _, c := range []struct {
		name string
		a, b op.Prefix
		want op.Prefix
		ok   bool
	}{
		{"same", v4(10, 0, 0, 0, 8), v4(10, 0, 0, 0, 8), v4(10, 0, 0, 0, 8), true},
		{"narrower allow", v4(10, 0, 0, 0, 8), v4(10, 1, 2, 0, 24), v4(10, 1, 2, 0, 24), true},
		{"narrower route", v4(10, 1, 0, 0, 16), v4(10, 0, 0, 0, 8), v4(10, 1, 0, 0, 16), true},
		{"disjoint", v4(10, 1, 0, 0, 16), v4(10, 2, 0, 0, 16), op.Prefix{}, false},
		{"bit inside byte", v4(10, 0, 0, 0, 9), v4(10, 128, 0, 0, 16), op.Prefix{}, false},
		{"bit inside byte, covered", v4(10, 128, 0, 0, 9), v4(10, 129, 0, 0, 16), v4(10, 129, 0, 0, 16), true},
		{"default route", v4(0, 0, 0, 0, 0), v4(192, 168, 0, 0, 16), v4(192, 168, 0, 0, 16), true},
		{"families differ", v4(0, 0, 0, 0, 0), v6(0, 0, 0), op.Prefix{}, false},
		{"v6", v6(0xfd, 0, 8), v6(0xfd, 0x10, 16), v6(0xfd, 0x10, 16), true},
		{"v6 disjoint", v6(0xfd, 0, 8), v6(0xfc, 0, 8), op.Prefix{}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, ab := range [][2]op.Prefix{{c.a, c.b}, {c.b, c.a}} {
				got, ok := overlap(&ab[0], &ab[1])
				if ok != c.ok || ok && got != c.want {
					t.Fatalf("overlap(%v, %v) = %v, %v; want %v, %v", ab[0], ab[1], got, ok, c.want, c.ok)
				}
			}
		})
	}
}

func TestPrefixIn(t *testing.T) {
	ps := []op.Prefix{v4(10, 1, 2, 0, 24), v6(0xfd, 0x10, 16)}
	for _, c := range []struct {
		name string
		addr [16]byte
		size uint8
		want bool
	}{
		{"inside", [16]byte{10, 1, 2, 77}, 4, true},
		{"outside", [16]byte{10, 1, 3, 1}, 4, false},
		{"v6 inside", [16]byte{0xfd, 0x10, 0xab}, 16, true},
		{"v6 outside", [16]byte{0xfd, 0x11}, 16, false},
		{"v4 bytes as v6", [16]byte{10, 1, 2, 77}, 16, false},
	} {
		if got := prefixIn(ps, &c.addr, c.size); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestPortIn(t *testing.T) {
	ranges := []op.PortRange{{Proto: op.ProtoTCP, Low: 22, High: 22}, {Proto: op.ProtoUDP, Low: 1000, High: 2000}, {Proto: 1}}
	for _, c := range []struct {
		name  string
		proto uint8
		port  uint16
		want  bool
	}{
		{"tcp 22", op.ProtoTCP, 22, true},
		{"tcp 23", op.ProtoTCP, 23, false},
		{"udp 22", op.ProtoUDP, 22, false},
		{"udp low", op.ProtoUDP, 1000, true},
		{"udp high", op.ProtoUDP, 2000, true},
		{"udp above", op.ProtoUDP, 2001, false},
		{"icmp", 1, 0, true},
		{"gre", 47, 0, false},
	} {
		if got := portIn(ranges, c.proto, c.port); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}
