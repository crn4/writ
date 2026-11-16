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
	ep := op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}, Port: 26662}
	remove, err := op.NewValidators()
	if err != nil {
		t.Fatal(err)
	}
	add, err := op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{0xee}, Freshness: pub("new anchor"), HasEndpoint: true, Endpoint: ep},
		op.Anchor{Validator: op.ValidatorKey{0xef}, Freshness: pub("anchor without address")})
	if err != nil {
		t.Fatal(err)
	}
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
		{"port 0", func(b []byte) []byte {
			zero := codec.AppendUint(codec.AppendBytes(codec.AppendArray(nil, 2), ep.Addr.Addr[:4]), 0)
			i := bytes.Index(b, ep.Append(nil))
			return append(append(append([]byte(nil), b[:i]...), zero...), b[i+len(ep.Append(nil)):]...)
		}},
	} {
		if _, err := restored(s, c.edit); err == nil {
			t.Errorf("%s: restored", c.name)
		}
	}
}
