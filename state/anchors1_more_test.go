package state_test

import (
	"bytes"
	"testing"

	"github.com/crn4/writ/op"
)

func TestAnchorSet1RegenesisAnchorAddressIsLong(t *testing.T) {
	w := newWorld(t)
	s := w.s
	ep := op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}, Port: 26662}
	c := s.Control()
	s.Regenesis([]byte("writ-next"), c.AppVersion, []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: pub("anchor")},
		{Validator: op.ValidatorKey{0xee}, Freshness: pub("regen anchor"), HasEndpoint: true, Endpoint: ep}})
	got := s.Control().Anchors
	if len(got) != 2 || got[1].Endpoint != ep || got[1].Since != 0 {
		t.Fatalf("anchors after Regenesis: %+v", got)
	}
	rec := controlRecord(s)
	if !bytes.Contains(rec, ep.Append(nil)) {
		t.Fatalf("the address of a Regenesis anchor is not in the record %x", rec)
	}
	back, err := restored(s, func(b []byte) []byte { return b })
	if err != nil || back.Commit() != s.Commit() || back.Control().Anchors[1] != got[1] {
		t.Fatalf("restore: %v", err)
	}
}
