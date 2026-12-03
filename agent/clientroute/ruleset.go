package clientroute

import (
	"encoding/binary"
	"net/netip"

	"github.com/crn4/writ/agent/nft"
	"github.com/crn4/writ/params"
)

const (
	Guard = "writ-guard"
	Exit  = "writ-exit"

	nfprotoIPv4 = 2
	nfprotoIPv6 = 10
	protoUDP    = 17
	protoTCP    = 6
	protoICMPv6 = 58

	bridgePriority = -200
	bridgeLeaving  = 300
	inetArriving   = -350
	natPriority    = -100
	guardPriority  = -150
	ctReply        = 1
)

var (
	loopback4    = netip.MustParsePrefix("127.0.0.0/8")
	loopback6    = netip.MustParsePrefix("::1/128")
	dhcp6Servers = netip.MustParsePrefix("ff02::1:2/128")
	ndTypes      = []byte{133, 135, 136, 143}
)

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }

func join(parts ...[]nft.Expr) []nft.Expr {
	var out []nft.Expr
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func then(v nft.Verdict) []nft.Expr { return []nft.Expr{nft.Then(v)} }

func ifname(key uint32, op uint32, name string) []nft.Expr {
	return []nft.Expr{nft.Meta(key), nft.Cmp(op, nft.IfName(name))}
}

func fam(v6 bool) []nft.Expr {
	f := byte(nfprotoIPv4)
	if v6 {
		f = nfprotoIPv6
	}
	return []nft.Expr{nft.Meta(nft.MetaNFProto), nft.Cmp(nft.CmpEq, []byte{f})}
}

func mask(p netip.Prefix) []byte {
	m := make([]byte, p.Addr().BitLen()/8)
	for i := range p.Bits() {
		m[i/8] |= 0x80 >> (i % 8)
	}
	return m
}

func addr(p netip.Prefix, source bool, op uint32) []nft.Expr {
	offset, length := uint32(16), uint32(4)
	if source {
		offset = 12
	}
	if p.Addr().Is6() {
		offset, length = 24, 16
		if source {
			offset = 8
		}
	}
	return join(fam(p.Addr().Is6()), []nft.Expr{nft.Payload(nft.BaseNetwork, offset, length), nft.Bitwise(mask(p)), nft.Cmp(op, p.Masked().Addr().AsSlice())})
}

func uid(op uint32, id uint32) []nft.Expr {
	return []nft.Expr{nft.Meta(nft.MetaSKUID), nft.Cmp(op, u32(id))}
}

func l4(proto byte) []nft.Expr {
	return []nft.Expr{nft.Meta(nft.MetaL4Proto), nft.Cmp(nft.CmpEq, []byte{proto})}
}

func port(offset uint32, p uint16) []nft.Expr {
	return []nft.Expr{nft.Payload(nft.BaseTransport, offset, 2), nft.Cmp(nft.CmpEq, nft.U16(p))}
}

func network(c *Config) netip.Prefix {
	var a [16]byte
	copy(a[:], c.Network[:])
	return netip.PrefixFrom(netip.AddrFrom16(a), 48)
}

func replace(bt *nft.Batch, family uint8, table string, keep bool) {
	bt.AddTable(family, table)
	bt.DelTable(family, table)
	if keep {
		bt.AddTable(family, table)
	}
}

type Bridge struct {
	Name  string
	Local []netip.Prefix
}

type Kernel struct {
	DHCP     bool
	Physical []string
	Virtual  []Bridge
}

func (k *Kernel) Local() []netip.Prefix {
	var out []netip.Prefix
	for _, b := range k.Virtual {
		out = append(out, b.Local...)
	}
	return out
}

var private = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("fc00::/7")}

func LocalPrefix(c *Config, p netip.Prefix) bool {
	p = p.Masked()
	if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 48 || p.Overlaps(params.CarrierGrade) || p.Overlaps(network(c)) {
		return false
	}
	for _, q := range private {
		if q.Contains(p.Addr()) && p.Bits() >= q.Bits() {
			return true
		}
	}
	return false
}

func Ruleset(c *Config, w *Want, k *Kernel, seq uint32) *nft.Batch {
	bt := nft.NewBatch(seq)
	guard(bt, c, w, k.Virtual, k.DHCP)
	replace(bt, nft.FamilyInet, Exit, w.Exit)
	if w.Exit {
		replace(bt, nft.FamilyBridge, Exit, true)
		exit(bt, c, w, k)
	}
	return bt
}

func BridgeRemoval(seq uint32) *nft.Batch {
	bt := nft.NewBatch(seq)
	replace(bt, nft.FamilyBridge, Exit, false)
	return bt
}

func Removal(seq uint32) *nft.Batch {
	bt := nft.NewBatch(seq)
	replace(bt, nft.FamilyInet, Guard, false)
	replace(bt, nft.FamilyInet, Exit, false)
	return bt
}

func GuardOnly(c *Config, pinned *Want, dhcp bool, seq uint32) *nft.Batch {
	bt := nft.NewBatch(seq)
	guard(bt, c, &Want{V4: pinned.V4, V6: pinned.V6}, nil, dhcp)
	return bt
}

func guard(bt *nft.Batch, c *Config, w *Want, bridges []Bridge, dhcp bool) {
	replace(bt, nft.FamilyInet, Guard, true)
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Guard, Name: "output", Type: "filter", Hook: nft.HookOutput, Policy: nft.Accept})
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Guard, Name: "arriving", Type: "filter", Hook: nft.HookPrerouting, Priority: guardPriority, Policy: nft.Accept})
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Guard, Name: "forward", Type: "filter", Hook: nft.HookForward, Policy: nft.Accept})
	rule := func(chain string, e ...[]nft.Expr) { bt.AddRule(nft.FamilyInet, Guard, chain, join(e...)...) }
	own := network(c)
	rule("output", ifname(nft.MetaOIFName, nft.CmpEq, "lo"), then(nft.Accept))
	rule("output", ifname(nft.MetaOIFName, nft.CmpEq, c.Interface), then(nft.Accept))
	rule("output", uid(nft.CmpEq, c.UID), then(nft.Accept))
	if dhcp {
		rule("output", fam(false), l4(protoUDP), port(0, 68), port(2, 67), then(nft.Accept))
	}
	for _, p := range []netip.Prefix{params.CarrierGrade, own} {
		rule("output", addr(p, false, nft.CmpEq), then(nft.Drop))
	}
	if !w.Exit {
		for _, p := range w.Prefixes {
			rule("output", addr(p, false, nft.CmpEq), then(nft.Drop))
		}
	}
	rule("arriving", ifname(nft.MetaIIFName, nft.CmpEq, "lo"), then(nft.Accept))
	rule("arriving", ifname(nft.MetaIIFName, nft.CmpEq, c.Interface), then(nft.Accept))
	rule("arriving", addr(own, true, nft.CmpEq), then(nft.Drop))
	if w.Exit {
		replies(rule, w, bridges)
	}
	for _, a := range []netip.Addr{w.V6, w.V4} {
		if a.IsValid() {
			rule("arriving", addr(netip.PrefixFrom(a, a.BitLen()), false, nft.CmpEq), then(nft.Drop))
		}
	}
	rule("arriving", addr(params.CarrierGrade, true, nft.CmpEq), []nft.Expr{nft.CtState(), nft.Bitwise(u32(nft.CtEstablished | nft.CtRelated)), nft.Cmp(nft.CmpEq, u32(0))}, then(nft.Drop))
	rule("forward", ifname(nft.MetaOIFName, nft.CmpEq, c.Interface), then(nft.Accept))
	for _, p := range []netip.Prefix{params.CarrierGrade, own} {
		rule("forward", addr(p, false, nft.CmpEq), then(nft.Drop))
	}
}

func replies(rule func(string, ...[]nft.Expr), w *Want, bridges []Bridge) {
	for _, b := range bridges {
		for _, p := range b.Local {
			a := w.V4
			if p.Addr().Is6() {
				a = w.V6
			}
			if a.IsValid() {
				rule("arriving", ifname(nft.MetaIIFName, nft.CmpEq, b.Name), addr(p, true, nft.CmpEq), addr(netip.PrefixFrom(a, a.BitLen()), false, nft.CmpEq),
					[]nft.Expr{nft.CtDirection(), nft.Cmp(nft.CmpEq, []byte{ctReply}), nft.CtOriginalDst(p.Addr().Is6()), nft.Bitwise(mask(p)), nft.Cmp(nft.CmpEq, p.Masked().Addr().AsSlice())},
					then(nft.Accept))
			}
		}
	}
}

func exit(bt *nft.Batch, c *Config, w *Want, k *Kernel) {
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Exit, Name: "output", Type: "filter", Hook: nft.HookOutput, Policy: nft.Accept})
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Exit, Name: "forward", Type: "filter", Hook: nft.HookForward, Policy: nft.Accept})
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Exit, Name: "redirect", Type: "nat", Hook: nft.HookOutput, Priority: natPriority, Policy: nft.Accept})
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Exit, Name: "arriving", Type: "filter", Hook: nft.HookPrerouting, Priority: inetArriving, Policy: nft.Accept})
	rule := func(chain string, e ...[]nft.Expr) { bt.AddRule(nft.FamilyInet, Exit, chain, join(e...)...) }
	rule("output", ifname(nft.MetaOIFName, nft.CmpEq, "lo"), then(nft.Accept))
	rule("output", ifname(nft.MetaOIFName, nft.CmpEq, c.Interface), then(nft.Accept))
	rule("output", uid(nft.CmpEq, c.UID), then(nft.Accept))
	for _, b := range k.Virtual {
		for _, p := range b.Local {
			rule("output", ifname(nft.MetaOIFName, nft.CmpEq, b.Name), addr(p, false, nft.CmpEq), then(nft.Accept))
		}
	}
	if k.DHCP {
		rule("output", fam(false), l4(protoUDP), port(0, 68), port(2, 67), then(nft.Accept))
		rule("output", l4(protoUDP), port(0, 546), port(2, 547), addr(dhcp6Servers, false, nft.CmpEq), then(nft.Accept))
	}
	for _, t := range ndTypes {
		rule("output", fam(true), l4(protoICMPv6), []nft.Expr{nft.Payload(nft.BaseTransport, 0, 1), nft.Cmp(nft.CmpEq, []byte{t})}, then(nft.Accept))
	}
	rule("output", then(nft.Drop))
	established := []nft.Expr{nft.CtState(), nft.Bitwise(u32(nft.CtEstablished | nft.CtRelated)), nft.Cmp(nft.CmpNeq, u32(0))}
	rule("forward", ifname(nft.MetaIIFName, nft.CmpEq, c.Interface), established, then(nft.Accept))
	rule("forward", ifname(nft.MetaOIFName, nft.CmpEq, c.Interface), then(nft.Accept))
	for _, b := range k.Virtual {
		rule("forward", ifname(nft.MetaIIFName, nft.CmpEq, b.Name), ifname(nft.MetaOIFName, nft.CmpEq, b.Name), then(nft.Accept))
	}
	rule("forward", []nft.Expr{nft.Meta(nft.MetaMark), nft.Bitwise(u32(c.BridgeMark)), nft.Cmp(nft.CmpEq, u32(c.BridgeMark))}, then(nft.Accept))
	rule("forward", then(nft.Drop))
	for _, r := range []struct {
		to   netip.Addr
		skip netip.Prefix
	}{{w.V4, loopback4}, {w.V6, loopback6}} {
		if !r.to.IsValid() {
			continue
		}
		f := byte(nfprotoIPv4)
		if r.to.Is6() {
			f = nfprotoIPv6
		}
		inner := params.CarrierGrade
		if r.to.Is6() {
			inner = network(c)
		}
		for _, proto := range []byte{protoUDP, protoTCP} {
			rule("redirect", uid(nft.CmpNeq, c.UID), addr(r.skip, false, nft.CmpNeq), addr(inner, false, nft.CmpNeq), l4(proto), port(2, 53),
				[]nft.Expr{nft.ImmediateTo(nft.Reg1, r.to.AsSlice()), nft.ImmediateTo(nft.Reg2, nft.U16(c.DNSPort)), nft.DNAT(f, nft.Reg1, nft.Reg2)})
		}
	}
	rule("arriving", []nft.Expr{nft.Meta(nft.MetaMark), nft.Bitwise(u32(^c.BridgeMark)), nft.SetMeta(nft.MetaMark)})
	bt.AddChain(nft.FamilyBridge, nft.Chain{Table: Exit, Name: "switched", Type: "filter", Hook: nft.HookForward, Priority: bridgePriority, Policy: nft.Accept})
	bt.AddChain(nft.FamilyBridge, nft.Chain{Table: Exit, Name: "leaving", Type: "filter", Hook: nft.HookPostrouting, Priority: bridgeLeaving, Policy: nft.Accept})
	for _, p := range k.Physical {
		bt.AddRule(nft.FamilyBridge, Exit, "switched", join(ifname(nft.MetaOIFName, nft.CmpEq, p), then(nft.Drop))...)
	}
	bt.AddRule(nft.FamilyBridge, Exit, "switched", nft.Meta(nft.MetaMark), nft.BitwiseXor(u32(^c.BridgeMark), u32(c.BridgeMark)), nft.SetMeta(nft.MetaMark))
	bt.AddRule(nft.FamilyBridge, Exit, "leaving", nft.Meta(nft.MetaMark), nft.Bitwise(u32(^c.BridgeMark)), nft.SetMeta(nft.MetaMark))
}
