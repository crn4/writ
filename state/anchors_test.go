package state_test

import (
	"bytes"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func TestAnchorRecords(t *testing.T) {
	w := newWorld(t)
	s := w.s
	ep := testEndpoint
	remove, err := op.NewValidators()
	if err != nil {
		t.Fatal(err)
	}
	add, err := op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{0xee}, Freshness: pub("new anchor"), HasEndpoint: true, Endpoint: ep},
		op.Anchor{Validator: op.ValidatorKey{0xef}, Freshness: pub("anchor without address")})
	if err != nil {
		t.Fatal(err)
	}
	s.SetUpgrade(now, 1, now+100)
	s.SetAnchors(&remove, &add, now)
	c := s.Control()
	var with, without state.Anchor
	for _, a := range c.Anchors {
		switch a.Validator {
		case op.ValidatorKey{0xee}:
			with = a
		case op.ValidatorKey{0xef}:
			without = a
		}
	}
	if with.Endpoint != ep || with.Since != now || without.Endpoint != (op.Endpoint{}) || without.Since != 0 {
		t.Fatalf("anchors after the change: %+v %+v", with, without)
	}
	rec := controlRecord(s)
	long := codec.AppendArray(nil, 4)
	long = codec.AppendBytes(long, with.Validator[:])
	long = codec.AppendUint(long, uint64(with.Freshness))
	long = ep.Append(long)
	long = codec.AppendUint(long, now)
	short := codec.AppendArray(nil, 2)
	short = codec.AppendBytes(short, without.Validator[:])
	short = codec.AppendUint(short, uint64(without.Freshness))
	if !bytes.Contains(rec, long) || !bytes.Contains(rec, short) {
		t.Fatalf("control record %x", rec)
	}
	got, err := restored(s, func(b []byte) []byte { return b })
	if err != nil || got.Commit() != s.Commit() || !bytes.Equal(controlRecord(got), rec) {
		t.Fatalf("restore: %v", err)
	}
	at := bytes.Index(rec, long)
	for _, c := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{"three items", func(b []byte) []byte { b[at] = 0x83; return b }},
		{"port 0", endpointAs(ep.Addr.Addr[:4], 0, 26656, ep.NodeID[:])},
		{"p2p port 0", endpointAs(ep.Addr.Addr[:4], 26662, 0, ep.NodeID[:])},
		{"p2p port equal to the service port", endpointAs(ep.Addr.Addr[:4], 26662, 26662, ep.NodeID[:])},
		{"a 19-byte node ID", endpointAs(ep.Addr.Addr[:4], 26662, 26656, ep.NodeID[:19])},
		{"a 21-byte node ID", endpointAs(ep.Addr.Addr[:4], 26662, 26656, append(ep.NodeID[:], 0))},
		{"a zero node ID", endpointAs(ep.Addr.Addr[:4], 26662, 26656, make([]byte, 20))},
		{"an address and a port only", func(b []byte) []byte {
			return replaced(b, ep.Append(nil), codec.AppendUint(codec.AppendBytes(codec.AppendArray(nil, 2), ep.Addr.Addr[:4]), 26662))
		}},
	} {
		if _, err := restored(s, c.edit); err == nil {
			t.Errorf("%s: restored", c.name)
		}
	}
}

func endpointAs(addr []byte, port, p2p uint64, node []byte) func([]byte) []byte {
	return func(b []byte) []byte {
		e := codec.AppendUint(codec.AppendUint(codec.AppendBytes(codec.AppendArray(nil, 4), addr), port), p2p)
		return replaced(b, testEndpoint.Append(nil), codec.AppendBytes(e, node))
	}
}

func replaced(b, old, new []byte) []byte {
	i := bytes.Index(b, old)
	return append(append(append([]byte(nil), b[:i]...), new...), b[i+len(old):]...)
}

var testEndpoint = op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}, Port: 26662, P2PPort: 26656, NodeID: [20]byte{0xab, 19: 0xcd}}
