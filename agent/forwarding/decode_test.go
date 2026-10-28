package forwarding

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

type attr struct {
	typ  uint16
	data []byte
}

func attrs(b []byte) []attr {
	var out []attr
	for len(b) >= 4 {
		l, typ := int(binary.NativeEndian.Uint16(b)), binary.NativeEndian.Uint16(b[2:])&0x7fff
		out = append(out, attr{typ, b[4:l]})
		b = b[min((l+3)&^3, len(b)):]
	}
	return out
}

func get(as []attr, typ uint16) []byte {
	for _, a := range as {
		if a.typ == typ {
			return a.data
		}
	}
	return nil
}

func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

func value(b []byte) []byte { return get(attrs(b), 1) }

func describe(name string, d []attr) string {
	switch name {
	case "meta":
		if get(d, 3) != nil {
			return "set " + map[uint32]string{3: "mark"}[be32(get(d, 2))]
		}
		return map[uint32]string{3: "mark", 6: "iifname", 7: "oifname", 15: "nfproto", 16: "l4proto"}[be32(get(d, 2))]
	case "cmp":
		op := map[uint32]string{0: "==", 1: "!=", 4: ">"}[be32(get(d, 2))]
		v := value(get(d, 3))
		if name := strings.TrimRight(string(v), "\x00"); len(v) == 16 && name != "" && strings.Trim(name, "abcdefghijklmnopqrstuvwxyz0123456789") == "" {
			return op + " " + name
		}
		return op + " " + hex.EncodeToString(v)
	case "payload":
		return fmt.Sprintf("payload %d/%d/%d", be32(get(d, 2)), be32(get(d, 3)), be32(get(d, 4)))
	case "bitwise":
		if x := value(get(d, 5)); len(x) > 0 && strings.Trim(hex.EncodeToString(x), "0") != "" {
			return "& " + hex.EncodeToString(value(get(d, 4))) + " ^ " + hex.EncodeToString(x)
		}
		return "& " + hex.EncodeToString(value(get(d, 4)))
	case "ct":
		return "ct state"
	case "exthdr":
		if get(d, 7) != nil {
			return "set maxseg"
		}
		return "maxseg"
	case "immediate":
		if be32(get(d, 1)) == 0 {
			return map[uint32]string{0: "drop", 1: "accept"}[be32(get(attrs(get(attrs(get(d, 2)), 2)), 1))]
		}
		return "load " + hex.EncodeToString(value(get(d, 2)))
	case "masq":
		return "masquerade"
	}
	return name
}

func rules(t *testing.T, b []byte) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for len(b) > 0 {
		l := int(binary.NativeEndian.Uint32(b))
		if binary.NativeEndian.Uint16(b[4:])&0xff == 6 {
			as := attrs(b[20:l])
			chain := strings.TrimRight(string(get(as, 2)), "\x00")
			var parts []string
			for _, elem := range attrs(get(as, 4)) {
				e := attrs(elem.data)
				parts = append(parts, describe(strings.TrimRight(string(get(e, 1)), "\x00"), attrs(get(e, 2))))
			}
			out[chain] = append(out[chain], strings.Join(parts, " "))
		}
		b = b[l:]
	}
	return out
}

func dst(p string) string {
	pf := netip.MustParsePrefix(p)
	m := make([]byte, pf.Addr().BitLen()/8)
	for i := range pf.Bits() {
		m[i/8] |= 0x80 >> (i % 8)
	}
	fam, off, n := "02", 16, 4
	if pf.Addr().Is6() {
		fam, off, n = "0a", 24, 16
	}
	return fmt.Sprintf("nfproto == %s payload 1/%d/%d & %s == %s", fam, off, n, hex.EncodeToString(m), hex.EncodeToString(pf.Addr().AsSlice()))
}

func TestRulesetMeaning(t *testing.T) {
	got := rules(t, Batch(live(), 1).Bytes())
	syn := "l4proto == 06 payload 2/13/1 & 06 == 02 maxseg > "
	want := map[string][]string{
		"input": {
			"iifname == writ9 " + dst("fd01:203:405::/48") + " accept",
			"iifname == writ9 " + dst("100.64.0.0/10") + " accept",
			"iifname == writ9 drop",
		},
		"forward": {
			"iifname == writ9 nfproto == 02 " + syn + "04d8 load 04d8 set maxseg",
			"iifname == writ9 nfproto == 0a " + syn + "04c4 load 04c4 set maxseg",
			"oifname == writ9 nfproto == 02 " + syn + "04d8 load 04d8 set maxseg",
			"oifname == writ9 nfproto == 0a " + syn + "04c4 load 04c4 set maxseg",
			"iifname == writ9 oifname == writ9 drop",
		},
		"postrouting": {
			"iifname == writ9 oifname != writ9 " + strings.Replace(dst("fd01:203:405::/48"), "1/24/16", "1/8/16", 1) + " masquerade",
			"iifname == writ9 oifname != writ9 " + strings.Replace(dst("100.64.0.0/10"), "1/16/4", "1/12/4", 1) + " masquerade",
		},
	}
	for _, p := range []string{"fd01:203:405::/48", "0.0.0.0/8", "127.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "fe80::/10", "ff00::/8"} {
		want["forward"] = append(want["forward"], "iifname == writ9 "+dst(p)+" drop")
	}
	want["forward"] = append(want["forward"],
		"iifname == writ9 accept",
		"oifname == writ9 ct state & 01000000 != 00000000 drop",
		"oifname == writ9 ct state & 06000000 != 00000000 accept",
		"oifname == writ9 drop")
	for chain, rs := range want {
		if strings.Join(got[chain], "\n") != strings.Join(rs, "\n") {
			t.Errorf("chain %s:\n%s\nwant\n%s", chain, strings.Join(got[chain], "\n"), strings.Join(rs, "\n"))
		}
	}
}
