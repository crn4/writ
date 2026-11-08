package invite

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestOpenSignature(t *testing.T) {
	k := private(t, "owner")
	o := Open{Mailbox: host(t).Ticket().Mailbox(), Key: public(t, "owner"), Height: 5, Expires: 9}
	if err := o.Sign(&k, []byte(chainID), rand.Reader); err != nil {
		t.Fatal(err)
	}
	got, err := DecodeOpen(o.Append(nil))
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	if !got.Verify(&pub, []byte(chainID)) {
		t.Fatal("a signed open does not verify")
	}
	if got.Verify(&pub, []byte("writ-other")) {
		t.Fatal("an open verifies for another chain")
	}
	got.Expires++
	if got.Verify(&pub, []byte(chainID)) {
		t.Fatal("an edited open verifies")
	}
	other := private(t, "other")
	if err := o.Sign(&other, []byte(chainID), rand.Reader); !errors.Is(err, ErrWire) {
		t.Fatalf("signing with a key that is not in the open: %v", err)
	}
}

func TestMailboxRequests(t *testing.T) {
	p := Put{Slot: Slot{Side: HostSide, Index: 1, Token: Token{7}}, Payload: []byte("x")}
	for name, b := range map[string][]byte{
		"side 2":        (&Put{Slot: Slot{Side: 2}, Payload: []byte("x")}).Append(nil),
		"slot 2":        (&Put{Slot: Slot{Index: 2}, Payload: []byte("x")}).Append(nil),
		"empty":         (&Put{}).Append(nil),
		"too long":      (&Put{Payload: make([]byte, MaxMessage+1)}).Append(nil),
		"trailing":      append(p.Append(nil), 0),
		"a slot as put": p.Slot.Append(nil),
	} {
		if _, err := DecodePut(b); !errors.Is(err, ErrWire) {
			t.Errorf("%s: %v", name, err)
		}
	}
	got, err := DecodePut(p.Append(nil))
	if err != nil || got.Side != HostSide || got.Index != 1 || got.Token != p.Token || string(got.Payload) != "x" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
}

func TestReturnedMessagesAreCopies(t *testing.T) {
	h := host(t)
	g, hello := guest(t, h, device(t, "node"))
	got, err := h.Request(hello)
	if err != nil {
		t.Fatal(err)
	}
	hello[0] ^= 1
	box, err := h.Offer(makeBundle(t, home), enroll(t, got, nil))
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Offer(box); err != nil {
		t.Fatal(err)
	}
	box[0] ^= 1
	confirm, err := h.Check(g.Code())
	if err != nil {
		t.Fatalf("an edit of the returned request changed the device code: %v", err)
	}
	if _, err := g.Confirm(confirm); err != nil {
		t.Fatalf("an edit of the returned offer changed the confirm code: %v", err)
	}
}

func FuzzMailboxWire(f *testing.F) {
	p := Put{Slot: Slot{Side: HostSide, Index: 1}, Payload: []byte("x")}
	o := Open{Key: public(f, "owner")}
	f.Add(byte(0), p.Append(nil))
	f.Add(byte(1), p.Slot.Append(nil))
	f.Add(byte(2), o.Append(nil))
	f.Fuzz(func(t *testing.T, which byte, b []byte) {
		switch which % 3 {
		case 0:
			if v, err := DecodePut(b); err == nil && !bytes.Equal(v.Append(nil), b) {
				t.Fatal("put: not canonical")
			}
		case 1:
			if v, err := DecodeSlot(b); err == nil && !bytes.Equal(v.Append(nil), b) {
				t.Fatal("slot: not canonical")
			}
		case 2:
			if v, err := DecodeOpen(b); err == nil && !bytes.Equal(v.Append(nil), b) {
				t.Fatal("open: not canonical")
			}
		}
	})
}
