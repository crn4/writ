package forwarding

import (
	"encoding/binary"
	"net/netip"

	"github.com/crn4/writ/agent/nft"
	"github.com/crn4/writ/params"
)

const (
	Table = "writ"

	nfprotoIPv4 = 2
	nfprotoIPv6 = 10
	protoTCP    = 6

	tcpFlagsOffset = 13
	flagSYN        = 0x02
	flagRST        = 0x04

	bridgePriority = -200
	bridgeLeaving  = 300
	inetArriving   = -350

	v4Overhead = 40
	v6Overhead = 60
)

type Config struct {
	Interface string
	Network   params.ULA
	MTU       int
	SNAT      bool
	Isolate4  bool
	Isolate6  bool
	Mark      uint32
}

var carrierGrade = netip.MustParsePrefix("100.64.0.0/10")

var backstop = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func family(p netip.Prefix) uint8 {
	if p.Addr().Is4() {
		return nfprotoIPv4
	}
	return nfprotoIPv6
}

func mask(p netip.Prefix) []byte {
	n := p.Addr().BitLen() / 8
	m := make([]byte, n)
	for i := range p.Bits() {
		m[i/8] |= 0x80 >> (i % 8)
	}
	return m
}

func matchAddr(p netip.Prefix, source bool) []nft.Expr {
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
	return []nft.Expr{
		nft.Meta(nft.MetaNFProto), nft.Cmp(nft.CmpEq, []byte{family(p)}),
		nft.Payload(nft.BaseNetwork, offset, length), nft.Bitwise(mask(p)), nft.Cmp(nft.CmpEq, p.Masked().Addr().AsSlice()),
	}
}

func network(c *Config) netip.Prefix {
	var a [16]byte
	copy(a[:], c.Network[:])
	return netip.PrefixFrom(netip.AddrFrom16(a), 48)
}

func iif(name string) []nft.Expr {
	return []nft.Expr{nft.Meta(nft.MetaIIFName), nft.Cmp(nft.CmpEq, nft.IfName(name))}
}

func oif(name string) []nft.Expr {
	return []nft.Expr{nft.Meta(nft.MetaOIFName), nft.Cmp(nft.CmpEq, nft.IfName(name))}
}

func notOif(name string) []nft.Expr {
	return []nft.Expr{nft.Meta(nft.MetaOIFName), nft.Cmp(nft.CmpNeq, nft.IfName(name))}
}

func join(parts ...[]nft.Expr) []nft.Expr {
	var out []nft.Expr
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func then(v nft.Verdict) []nft.Expr { return []nft.Expr{nft.Then(v)} }

func clamp(fam uint8, mss uint16) []nft.Expr {
	return []nft.Expr{
		nft.Meta(nft.MetaNFProto), nft.Cmp(nft.CmpEq, []byte{fam}),
		nft.Meta(nft.MetaL4Proto), nft.Cmp(nft.CmpEq, []byte{protoTCP}),
		nft.Payload(nft.BaseTransport, tcpFlagsOffset, 1), nft.Bitwise([]byte{flagSYN | flagRST}), nft.Cmp(nft.CmpEq, []byte{flagSYN}),
		nft.TCPOption(nft.TCPOptMaxSeg, 2, 2), nft.Cmp(nft.CmpGt, nft.U16(mss)),
		nft.Immediate(nft.U16(mss)), nft.SetTCPOption(nft.TCPOptMaxSeg, 2, 2),
	}
}

func Batch(c *Config, seq uint32) *nft.Batch {
	bt := nft.NewBatch(seq)
	bt.AddTable(nft.FamilyInet, Table)
	bt.DelTable(nft.FamilyInet, Table)
	bt.AddTable(nft.FamilyInet, Table)
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Table, Name: "input", Type: "filter", Hook: nft.HookInput, Policy: nft.Accept})
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Table, Name: "forward", Type: "filter", Hook: nft.HookForward, Policy: nft.Accept})
	bt.AddChain(nft.FamilyInet, nft.Chain{Table: Table, Name: "postrouting", Type: "nat", Hook: nft.HookPostrouting, Priority: 100, Policy: nft.Accept})
	own := network(c)
	rule := func(chain string, e ...[]nft.Expr) { bt.AddRule(nft.FamilyInet, Table, chain, join(e...)...) }
	rule("input", iif(c.Interface), matchAddr(own, false), then(nft.Accept))
	rule("input", iif(c.Interface), matchAddr(carrierGrade, false), then(nft.Accept))
	rule("input", iif(c.Interface), then(nft.Drop))
	for _, dir := range [][]nft.Expr{iif(c.Interface), oif(c.Interface)} {
		rule("forward", dir, clamp(nfprotoIPv4, uint16(c.MTU-v4Overhead)))
		rule("forward", dir, clamp(nfprotoIPv6, uint16(c.MTU-v6Overhead)))
	}
	rule("forward", iif(c.Interface), oif(c.Interface), then(nft.Drop))
	for _, iso := range []struct {
		on  bool
		fam uint8
	}{{c.Isolate4, nfprotoIPv4}, {c.Isolate6, nfprotoIPv6}} {
		if iso.on {
			rule("forward", []nft.Expr{nft.Meta(nft.MetaNFProto), nft.Cmp(nft.CmpEq, []byte{iso.fam})},
				[]nft.Expr{nft.Meta(nft.MetaMark), nft.Bitwise(u32(c.Mark)), nft.Cmp(nft.CmpEq, u32(c.Mark))}, then(nft.Accept))
			rule("forward", []nft.Expr{nft.Meta(nft.MetaNFProto), nft.Cmp(nft.CmpEq, []byte{iso.fam})},
				[]nft.Expr{nft.Meta(nft.MetaIIFName), nft.Cmp(nft.CmpNeq, nft.IfName(c.Interface))}, notOif(c.Interface), then(nft.Drop))
		}
	}
	for _, p := range append([]netip.Prefix{own}, backstop...) {
		rule("forward", iif(c.Interface), matchAddr(p, false), then(nft.Drop))
	}
	rule("forward", iif(c.Interface), then(nft.Accept))
	rule("forward", oif(c.Interface), []nft.Expr{nft.CtState(), nft.Bitwise(u32(nft.CtInvalid)), nft.Cmp(nft.CmpNeq, u32(0))}, then(nft.Drop))
	rule("forward", oif(c.Interface), []nft.Expr{nft.CtState(), nft.Bitwise(u32(nft.CtEstablished | nft.CtRelated)), nft.Cmp(nft.CmpNeq, u32(0))}, then(nft.Accept))
	rule("forward", oif(c.Interface), then(nft.Drop))
	if c.Isolate4 || c.Isolate6 {
		bt.AddTable(nft.FamilyBridge, Table)
		bt.DelTable(nft.FamilyBridge, Table)
		bt.AddTable(nft.FamilyBridge, Table)
		bt.AddChain(nft.FamilyBridge, nft.Chain{Table: Table, Name: "switched", Type: "filter", Hook: nft.HookForward, Priority: bridgePriority, Policy: nft.Accept})
		bt.AddRule(nft.FamilyBridge, Table, "switched", nft.Meta(nft.MetaMark), nft.BitwiseXor(u32(^c.Mark), u32(c.Mark)), nft.SetMeta(nft.MetaMark))
		bt.AddChain(nft.FamilyBridge, nft.Chain{Table: Table, Name: "leaving", Type: "filter", Hook: nft.HookPostrouting, Priority: bridgeLeaving, Policy: nft.Accept})
		bt.AddRule(nft.FamilyBridge, Table, "leaving", nft.Meta(nft.MetaMark), nft.Bitwise(u32(^c.Mark)), nft.SetMeta(nft.MetaMark))
		bt.AddChain(nft.FamilyInet, nft.Chain{Table: Table, Name: "arriving", Type: "filter", Hook: nft.HookPrerouting, Priority: inetArriving, Policy: nft.Accept})
		bt.AddRule(nft.FamilyInet, Table, "arriving", nft.Meta(nft.MetaMark), nft.Bitwise(u32(^c.Mark)), nft.SetMeta(nft.MetaMark))
	}
	if c.SNAT {
		for _, p := range []netip.Prefix{own, carrierGrade} {
			rule("postrouting", iif(c.Interface), notOif(c.Interface), matchAddr(p, true), []nft.Expr{nft.Masquerade()})
		}
	}
	return bt
}

func BridgeRemoval(seq uint32) *nft.Batch {
	bt := nft.NewBatch(seq)
	bt.AddTable(nft.FamilyBridge, Table)
	bt.DelTable(nft.FamilyBridge, Table)
	return bt
}

func Removal(seq uint32, bridge bool) *nft.Batch {
	bt := nft.NewBatch(seq)
	fams := []uint8{nft.FamilyInet}
	if bridge {
		fams = append(fams, nft.FamilyBridge)
	}
	for _, fam := range fams {
		bt.AddTable(fam, Table)
		bt.DelTable(fam, Table)
	}
	return bt
}

func u32(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
