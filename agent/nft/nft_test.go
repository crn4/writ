package nft

import (
	"encoding/binary"
	"testing"
)

func walk(t *testing.T, b []byte, depth int) {
	t.Helper()
	for len(b) > 0 {
		if len(b) < 4 {
			t.Fatalf("a cut attribute header at depth %d", depth)
		}
		l, typ := int(binary.NativeEndian.Uint16(b)), binary.NativeEndian.Uint16(b[2:])
		if l < 4 || l > len(b) {
			t.Fatalf("attribute length %d of %d at depth %d", l, len(b), depth)
		}
		if typ&nested != 0 {
			walk(t, b[4:l], depth+1)
		}
		b = b[min((l+3)&^3, len(b)):]
	}
}

func TestBatchFraming(t *testing.T) {
	bt := NewBatch(7)
	bt.AddTable(FamilyInet, "writ")
	bt.AddChain(FamilyInet, Chain{Table: "writ", Name: "forward", Type: "filter", Hook: HookForward, Policy: Accept})
	bt.AddRule(FamilyInet, "writ", "forward", Meta(MetaIIFName), Cmp(CmpEq, IfName("writ0")), Payload(BaseNetwork, 16, 4),
		Bitwise([]byte{255, 0, 0, 0}), Cmp(CmpEq, []byte{127, 0, 0, 0}), CtState(), TCPOption(TCPOptMaxSeg, 2, 2), Immediate(U16(1240)),
		SetTCPOption(TCPOptMaxSeg, 2, 2), Masquerade(), Then(Drop))
	b := bt.Bytes()
	total := len(b)
	seqs := []uint32{}
	types := []uint16{}
	for len(b) > 0 {
		l := int(binary.NativeEndian.Uint32(b))
		if l < 20 || l > len(b) || l%4 != 0 {
			t.Fatalf("message length %d of %d", l, len(b))
		}
		types = append(types, binary.NativeEndian.Uint16(b[4:]))
		seqs = append(seqs, binary.NativeEndian.Uint32(b[8:]))
		walk(t, b[20:l], 0)
		b = b[l:]
	}
	want := []uint16{msgBatchBegin, subsysNFTables<<8 | msgNewTable, subsysNFTables<<8 | msgNewChain, subsysNFTables<<8 | msgNewRule, msgBatchEnd}
	if len(types) != len(want) {
		t.Fatalf("types %x", types)
	}
	for i := range want {
		if types[i] != want[i] || seqs[i] != uint32(7+i) {
			t.Fatalf("message %d: type %x seq %d", i, types[i], seqs[i])
		}
	}
	if bt.Seq() != 12 {
		t.Fatalf("next sequence %d", bt.Seq())
	}
	again := bt.Bytes()
	if len(again) != total || bt.Seq() != 12 {
		t.Fatal("a second Bytes changed the batch")
	}
	if first, last := bt.Commands(); first != 8 || last != 10 {
		t.Fatalf("commands %d..%d", first, last)
	}
}
