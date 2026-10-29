package dataplane

import (
	"errors"
	"net/netip"
	"testing"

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
