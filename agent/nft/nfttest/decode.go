package nfttest

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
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
		return map[uint32]string{3: "mark", 6: "iifname", 7: "oifname", 10: "skuid", 15: "nfproto", 16: "l4proto"}[be32(get(d, 2))]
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
		if dir := get(d, 3); len(dir) == 1 {
			return "ct " + map[byte]string{0: "original", 1: "reply"}[dir[0]] + " " + map[uint32]string{0x14: "ip daddr", 0x16: "ip6 daddr"}[be32(get(d, 2))]
		}
		return map[uint32]string{0: "ct state", 1: "ct direction"}[be32(get(d, 2))]
	case "exthdr":
		if get(d, 7) != nil {
			return "set maxseg"
		}
		return "maxseg"
	case "immediate":
		if be32(get(d, 1)) == 0 {
			return map[uint32]string{0: "drop", 1: "accept"}[be32(get(attrs(get(attrs(get(d, 2)), 2)), 1))]
		}
		if r := be32(get(d, 1)); r != 1 {
			return fmt.Sprintf("load r%d %s", r, hex.EncodeToString(value(get(d, 2))))
		}
		return "load " + hex.EncodeToString(value(get(d, 2)))
	case "masq":
		return "masquerade"
	case "nat":
		return fmt.Sprintf("nat %d family %d addr r%d port r%d", be32(get(d, 1)), be32(get(d, 2)), be32(get(d, 3)), be32(get(d, 5)))
	}
	return name
}

func Rules(b []byte) map[string][]string {
	out := map[string][]string{}
	for len(b) > 0 {
		l := int(binary.NativeEndian.Uint32(b))
		if binary.NativeEndian.Uint16(b[4:])&0xff == 6 {
			as := attrs(b[20:l])
			chain := strings.TrimRight(string(get(as, 1)), "\x00") + "/" + strings.TrimRight(string(get(as, 2)), "\x00")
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

func Dst(p string) string {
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

func Src(p string) string {
	pf := netip.MustParsePrefix(p)
	m := make([]byte, pf.Addr().BitLen()/8)
	for i := range pf.Bits() {
		m[i/8] |= 0x80 >> (i % 8)
	}
	fam, off, n := "02", 12, 4
	if pf.Addr().Is6() {
		fam, off, n = "0a", 8, 16
	}
	return fmt.Sprintf("nfproto == %s payload 1/%d/%d & %s == %s", fam, off, n, hex.EncodeToString(m), hex.EncodeToString(pf.Addr().AsSlice()))
}

func Chains(b []byte) map[string]string {
	out := map[string]string{}
	for len(b) > 0 {
		l := int(binary.NativeEndian.Uint32(b))
		if binary.NativeEndian.Uint16(b[4:])&0xff == 3 {
			as := attrs(b[20:l])
			name := strings.TrimRight(string(get(as, 1)), "\x00") + "/" + strings.TrimRight(string(get(as, 3)), "\x00")
			hook := attrs(get(as, 4))
			out[name] = fmt.Sprintf("%s hook %d priority %d policy %d", strings.TrimRight(string(get(as, 7)), "\x00"), be32(get(hook, 1)), int32(be32(get(hook, 2))), be32(get(as, 5)))
		}
		b = b[l:]
	}
	return out
}
