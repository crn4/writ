package nft

import (
	"encoding/binary"
)

const (
	subsysNFTables = 10
	msgBatchBegin  = 0x10
	msgBatchEnd    = 0x11

	msgNewTable = 0
	msgGetTable = 1
	msgDelTable = 2
	msgNewChain = 3
	msgNewRule  = 6

	flagRequest = 0x1
	flagAck     = 0x4
	flagCreate  = 0x400

	nested = 0x8000

	FamilyInet   = 1
	FamilyBridge = 7

	attrTableName = 1

	attrChainTable  = 1
	attrChainName   = 3
	attrChainHook   = 4
	attrChainPolicy = 5
	attrChainType   = 7
	attrHookNum     = 1
	attrHookPrio    = 2

	attrRuleTable = 1
	attrRuleChain = 2
	attrRuleExprs = 4
	attrListElem  = 1
	attrExprName  = 1
	attrExprData  = 2

	attrDataValue   = 1
	attrDataVerdict = 2
	attrVerdictCode = 1
)

type Hook uint32

const (
	HookPrerouting  Hook = 0
	HookInput       Hook = 1
	HookForward     Hook = 2
	HookOutput      Hook = 3
	HookPostrouting Hook = 4
)

type Verdict int32

const (
	Drop   Verdict = 0
	Accept Verdict = 1
)

type Batch struct {
	b      []byte
	first  uint32
	seq    uint32
	closed bool
}

func NewBatch(seq uint32) *Batch {
	bt := &Batch{first: seq, seq: seq}
	bt.message(msgBatchBegin, flagRequest, 0, func() {})
	binary.BigEndian.PutUint16(bt.b[len(bt.b)-2:], subsysNFTables)
	return bt
}

func (bt *Batch) Bytes() []byte {
	if !bt.closed {
		bt.message(msgBatchEnd, flagRequest, 0, func() {})
		binary.BigEndian.PutUint16(bt.b[len(bt.b)-2:], subsysNFTables)
		bt.closed = true
	}
	return bt.b
}

func (bt *Batch) Seq() uint32 { return bt.seq }

func (bt *Batch) Commands() (first, last uint32) {
	bt.Bytes()
	return bt.first + 1, bt.seq - 2
}

func (bt *Batch) message(typ uint16, flags uint16, family uint8, body func()) {
	start := len(bt.b)
	bt.b = binary.NativeEndian.AppendUint32(bt.b, 0)
	bt.b = binary.NativeEndian.AppendUint16(bt.b, typ)
	bt.b = binary.NativeEndian.AppendUint16(bt.b, flags)
	bt.b = binary.NativeEndian.AppendUint32(bt.b, bt.seq)
	bt.b = binary.NativeEndian.AppendUint32(bt.b, 0)
	bt.b = append(bt.b, family, 0, 0, 0)
	body()
	binary.NativeEndian.PutUint32(bt.b[start:], uint32(len(bt.b)-start))
	bt.seq++
}

func (bt *Batch) command(cmd uint16, flags uint16, family uint8, body func()) {
	bt.message(subsysNFTables<<8|cmd, flagRequest|flagAck|flags, family, body)
}

func (bt *Batch) attr(typ uint16, data []byte) {
	bt.b = binary.NativeEndian.AppendUint16(bt.b, uint16(4+len(data)))
	bt.b = binary.NativeEndian.AppendUint16(bt.b, typ)
	bt.b = append(bt.b, data...)
	for len(bt.b)%4 != 0 {
		bt.b = append(bt.b, 0)
	}
}

func (bt *Batch) str(typ uint16, s string) {
	bt.attr(typ, append([]byte(s), 0))
}

func (bt *Batch) u32(typ uint16, v uint32) {
	bt.attr(typ, binary.BigEndian.AppendUint32(nil, v))
}

func (bt *Batch) nest(typ uint16, body func()) {
	start := len(bt.b)
	bt.b = binary.NativeEndian.AppendUint32(bt.b, 0)
	body()
	binary.NativeEndian.PutUint16(bt.b[start:], uint16(len(bt.b)-start))
	binary.NativeEndian.PutUint16(bt.b[start+2:], typ|nested)
}

func (bt *Batch) AddTable(family uint8, name string) {
	bt.command(msgNewTable, flagCreate, family, func() { bt.str(attrTableName, name) })
}

func GetTable(seq uint32, family uint8, name string) []byte {
	bt := &Batch{seq: seq}
	bt.message(subsysNFTables<<8|msgGetTable, flagRequest|flagAck, family, func() { bt.str(attrTableName, name) })
	return bt.b
}

func (bt *Batch) DelTable(family uint8, name string) {
	bt.command(msgDelTable, 0, family, func() { bt.str(attrTableName, name) })
}

type Chain struct {
	Table, Name, Type string
	Hook              Hook
	Priority          int32
	Policy            Verdict
}

func (bt *Batch) AddChain(family uint8, c Chain) {
	bt.command(msgNewChain, flagCreate, family, func() {
		bt.str(attrChainTable, c.Table)
		bt.str(attrChainName, c.Name)
		bt.nest(attrChainHook, func() {
			bt.u32(attrHookNum, uint32(c.Hook))
			bt.u32(attrHookPrio, uint32(c.Priority))
		})
		bt.u32(attrChainPolicy, uint32(c.Policy))
		bt.str(attrChainType, c.Type)
	})
}

func (bt *Batch) AddRule(family uint8, table, chain string, exprs ...Expr) {
	bt.command(msgNewRule, flagCreate|0x800, family, func() {
		bt.str(attrRuleTable, table)
		bt.str(attrRuleChain, chain)
		bt.nest(attrRuleExprs, func() {
			for _, e := range exprs {
				bt.nest(attrListElem, func() {
					bt.str(attrExprName, e.name)
					bt.nest(attrExprData, func() { e.data(bt) })
				})
			}
		})
	})
}

type Expr struct {
	name string
	data func(*Batch)
}
