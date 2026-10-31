package rtnl

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestRouteRoundTrip(t *testing.T) {
	for _, r := range []Route{
		{Dst: netip.MustParsePrefix("10.1.0.0/16"), Table: 0x7772, Metric: 1 << 30, Unreachable: true},
		{Dst: netip.MustParsePrefix("10.1.0.0/16"), Table: 0x7772, Metric: 100, Oif: 7, Src: netip.MustParseAddr("100.64.0.9")},
		{Dst: netip.MustParsePrefix("2001:db8::/32"), Table: 0x7772, Metric: 100, Oif: 7, Src: netip.MustParseAddr("fd01:203:405::9")},
	} {
		msgs, err := Split(AddRoute(nil, 9, &r))
		if err != nil || len(msgs) != 1 || !IsRoute(&msgs[0]) || msgs[0].Seq != 9 || msgs[0].Flags&flagAck == 0 {
			t.Fatalf("%v: %v %v", r, msgs, err)
		}
		got, err := ParseRoute(msgs[0].Body)
		if err != nil || got != r {
			t.Fatalf("parsed %+v %v, want %+v", got, err, r)
		}
		body := msgs[0].Body
		if r.Unreachable && (body[7] != routeUnreachable || body[6] != scopeUniverse) || !r.Unreachable && (body[7] != routeUnicast || body[6] != scopeLink) {
			t.Fatalf("type %d scope %d", body[7], body[6])
		}
		del, _ := Split(DelRoute(nil, 10, &r))
		got, err = ParseRoute(del[0].Body)
		if err != nil || got.Dst != r.Dst || got.Table != r.Table || got.Metric != r.Metric || got.Oif != 0 || del[0].Body[6] != scopeNowhere {
			t.Fatalf("delete %+v %v", got, err)
		}
	}
}

func TestRuleRoundTrip(t *testing.T) {
	for _, r := range []Rule{{Priority: 5100, Table: 0x7772, UIDs: true, UIDStart: 991, UIDEnd: 991, Invert: true}, {V6: true, Priority: 5100, Table: 0x7772, UIDs: true, UIDStart: 5, UIDEnd: 9}, {Priority: 4000, Table: 0x7772}, {Priority: 5099, Table: 0x7772, Src: netip.MustParsePrefix("100.64.0.9/32")},
		{V6: true, Priority: 5099, Table: 0x7772, Src: netip.MustParsePrefix("fd01:203:405::9/128")}, {Priority: 5098, Table: 254, Iif: "writ0"}, {Priority: 5097, Table: 254, Dst: netip.MustParsePrefix("172.17.0.0/16")}, {Priority: 5098, Table: 254, Iif: "writ0", Proto: 0x77}} {
		msgs, err := Split(AddRule(DelRule(nil, 1, &r), 2, &r))
		if err != nil || len(msgs) != 2 || msgs[1].Seq != 2 {
			t.Fatalf("%v %v", msgs, err)
		}
		if msgs[1].Flags&flagExcl == 0 || msgs[0].Flags&flagExcl != 0 {
			t.Fatal("a rule is added without EXCL, so a repeat would duplicate it")
		}
		for _, m := range msgs {
			got, err := ParseRule(m.Body)
			if err != nil || got != r {
				t.Fatalf("parsed %+v %v, want %+v", got, err, r)
			}
			if m.Body[7] != ruleToTable {
				t.Fatal("not a lookup rule")
			}
		}
	}
}

func TestSplitRefuses(t *testing.T) {
	ok := AddRule(nil, 1, &Rule{Priority: 1, Table: 2})
	for _, b := range [][]byte{ok[:10], append(ok[:len(ok):len(ok)], 1, 2, 3), func() []byte {
		c := append([]byte(nil), ok...)
		binary.NativeEndian.PutUint32(c, uint32(len(c)+4))
		return c
	}()} {
		if _, err := Split(b); err == nil {
			t.Fatalf("accepted %x", b)
		}
	}
	if _, err := ParseRoute(make([]byte, 4)); err == nil {
		t.Fatal("short route")
	}
	bad := AddRoute(nil, 1, &Route{Dst: netip.MustParsePrefix("10.0.0.0/8")})
	msgs, _ := Split(bad)
	msgs[0].Body[0] = familyInet6
	if _, err := ParseRoute(msgs[0].Body); err == nil {
		t.Fatal("an IPv4 destination in an IPv6 route")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(AddRoute(nil, 1, &Route{Dst: netip.MustParsePrefix("10.0.0.0/8"), Table: 3, Oif: 2}))
	f.Add(AddRule(nil, 1, &Rule{Priority: 1, Table: 2, Invert: true}))
	f.Fuzz(func(t *testing.T, b []byte) {
		msgs, err := Split(b)
		if err != nil {
			return
		}
		for _, m := range msgs {
			if r, err := ParseRoute(m.Body); err == nil && !r.Dst.IsValid() {
				t.Fatal("an invalid destination parsed")
			}
			ParseRule(m.Body)
			Errno(&m)
		}
	})
}

func TestParseAddr(t *testing.T) {
	body := []byte{familyInet, 16, addrPermanent, 0, 5, 0, 0, 0}
	w := builder{body}
	w.attr(addrAttrAddress, []byte{172, 17, 0, 1})
	a, err := ParseAddr(w.b)
	if err != nil || a.Prefix != netip.MustParsePrefix("172.17.0.1/16") || a.Index != 5 || !a.Permanent {
		t.Fatalf("%+v %v", a, err)
	}
	w.u32(addrAttrFlags, 0)
	if a, err := ParseAddr(w.b); err != nil || a.Permanent {
		t.Fatalf("IFA_FLAGS did not override the header flags: %+v %v", a, err)
	}
	six := builder{[]byte{familyInet6, 64, 0, 0, 7, 0, 0, 0}}
	six.attr(addrAttrAddress, netip.MustParseAddr("fd00:d0c::1").AsSlice())
	if a, err := ParseAddr(six.b); err != nil || a.Prefix != netip.MustParsePrefix("fd00:d0c::1/64") || a.Permanent {
		t.Fatalf("%+v %v", a, err)
	}
	if _, err := ParseAddr(six.b[:6]); err == nil {
		t.Fatal("a short address")
	}
}
