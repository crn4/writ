package nft

import "encoding/binary"

const (
	regVerdict = 0
	Reg1       = 1
	Reg2       = 2

	MetaNFProto = 15
	MetaL4Proto = 16
	MetaIIFName = 6
	MetaOIFName = 7
	MetaPktType = 19
	MetaSKUID   = 10
	MetaMark    = 3

	CmpEq  = 0
	CmpNeq = 1
	CmpGt  = 4

	BaseNetwork   = 1
	BaseTransport = 2

	CtInvalid     = 1
	CtEstablished = 2
	CtRelated     = 4
	CtNew         = 8

	TCPOptMaxSeg = 2

	attrMetaDreg = 1
	attrMetaKey  = 2
	attrMetaSreg = 3

	attrCmpSreg = 1
	attrCmpOp   = 2
	attrCmpData = 3

	attrCtDreg = 1
	attrCtKey  = 2
	attrCtDir  = 3
	ctKeyState = 0
	ctKeyDir   = 1
	ctKeyDst4  = 0x14
	ctKeyDst6  = 0x16
	ctOriginal = 0

	attrBitwiseSreg = 1
	attrBitwiseDreg = 2
	attrBitwiseLen  = 3
	attrBitwiseMask = 4
	attrBitwiseXor  = 5

	attrPayloadDreg   = 1
	attrPayloadBase   = 2
	attrPayloadOffset = 3
	attrPayloadLen    = 4

	attrImmediateDreg = 1
	attrImmediateData = 2

	attrExthdrDreg   = 1
	attrExthdrType   = 2
	attrExthdrOffset = 3
	attrExthdrLen    = 4
	attrExthdrOp     = 6
	attrExthdrSreg   = 7
	exthdrOpTCPOpt   = 1

	attrNatType        = 1
	attrNatFamily      = 2
	attrNatRegAddrMin  = 3
	attrNatRegProtoMin = 5
	natDNAT            = 1
)

func Meta(key uint32) Expr {
	return Expr{"meta", func(bt *Batch) {
		bt.u32(attrMetaKey, key)
		bt.u32(attrMetaDreg, Reg1)
	}}
}

func SetMeta(key uint32) Expr {
	return Expr{"meta", func(bt *Batch) {
		bt.u32(attrMetaKey, key)
		bt.u32(attrMetaSreg, Reg1)
	}}
}

func Cmp(op uint32, data []byte) Expr {
	return Expr{"cmp", func(bt *Batch) {
		bt.u32(attrCmpSreg, Reg1)
		bt.u32(attrCmpOp, op)
		bt.nest(attrCmpData, func() { bt.attr(attrDataValue, data) })
	}}
}

func CtState() Expr { return ct(ctKeyState) }

func CtDirection() Expr { return ct(ctKeyDir) }

func CtOriginalDst(v6 bool) Expr {
	key := uint32(ctKeyDst4)
	if v6 {
		key = ctKeyDst6
	}
	return Expr{"ct", func(bt *Batch) {
		bt.u32(attrCtKey, key)
		bt.attr(attrCtDir, []byte{ctOriginal})
		bt.u32(attrCtDreg, Reg1)
	}}
}

func ct(key uint32) Expr {
	return Expr{"ct", func(bt *Batch) {
		bt.u32(attrCtKey, key)
		bt.u32(attrCtDreg, Reg1)
	}}
}

func Bitwise(mask []byte) Expr { return BitwiseXor(mask, make([]byte, len(mask))) }

func BitwiseXor(mask, xor []byte) Expr {
	return Expr{"bitwise", func(bt *Batch) {
		bt.u32(attrBitwiseSreg, Reg1)
		bt.u32(attrBitwiseDreg, Reg1)
		bt.u32(attrBitwiseLen, uint32(len(mask)))
		bt.nest(attrBitwiseMask, func() { bt.attr(attrDataValue, mask) })
		bt.nest(attrBitwiseXor, func() { bt.attr(attrDataValue, xor) })
	}}
}

func Payload(base, offset, length uint32) Expr {
	return Expr{"payload", func(bt *Batch) {
		bt.u32(attrPayloadDreg, Reg1)
		bt.u32(attrPayloadBase, base)
		bt.u32(attrPayloadOffset, offset)
		bt.u32(attrPayloadLen, length)
	}}
}

func Then(v Verdict) Expr {
	return Expr{"immediate", func(bt *Batch) {
		bt.u32(attrImmediateDreg, regVerdict)
		bt.nest(attrImmediateData, func() {
			bt.nest(attrDataVerdict, func() { bt.u32(attrVerdictCode, uint32(v)) })
		})
	}}
}

func Immediate(data []byte) Expr { return ImmediateTo(Reg1, data) }

func ImmediateTo(reg uint32, data []byte) Expr {
	return Expr{"immediate", func(bt *Batch) {
		bt.u32(attrImmediateDreg, reg)
		bt.nest(attrImmediateData, func() { bt.attr(attrDataValue, data) })
	}}
}

func DNAT(family uint8, addr, port uint32) Expr {
	return Expr{"nat", func(bt *Batch) {
		bt.u32(attrNatType, natDNAT)
		bt.u32(attrNatFamily, uint32(family))
		bt.u32(attrNatRegAddrMin, addr)
		bt.u32(attrNatRegProtoMin, port)
	}}
}

func Masquerade() Expr { return Expr{"masq", func(*Batch) {}} }

func TCPOption(kind uint8, offset, length uint32) Expr {
	return Expr{"exthdr", func(bt *Batch) {
		bt.u32(attrExthdrDreg, Reg1)
		bt.attr(attrExthdrType, []byte{kind})
		bt.u32(attrExthdrOffset, offset)
		bt.u32(attrExthdrLen, length)
		bt.u32(attrExthdrOp, exthdrOpTCPOpt)
	}}
}

func SetTCPOption(kind uint8, offset, length uint32) Expr {
	return Expr{"exthdr", func(bt *Batch) {
		bt.u32(attrExthdrSreg, Reg1)
		bt.attr(attrExthdrType, []byte{kind})
		bt.u32(attrExthdrOffset, offset)
		bt.u32(attrExthdrLen, length)
		bt.u32(attrExthdrOp, exthdrOpTCPOpt)
	}}
}

func IfName(name string) []byte {
	b := make([]byte, 16)
	copy(b, name)
	return b
}

func U16(v uint16) []byte { return binary.BigEndian.AppendUint16(nil, v) }
