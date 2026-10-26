package dataplane

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/crn4/writ/params"
)

func TestAddress(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	sum := sha256.Sum256(append([]byte("writ/address\x00"), key...))
	want := "fd0102030405" + hex.EncodeToString(sum[:10])
	got := Address(params.ULA{0xfd, 1, 2, 3, 4, 5}, key)
	if hex.EncodeToString(got[:]) != want {
		t.Fatalf("address %x, want %s", got, want)
	}
	if Mapped([4]byte{100, 64, 0, 9}) != [16]byte{10: 0xff, 11: 0xff, 12: 100, 13: 64, 14: 0, 15: 9} {
		t.Fatal("mapped IPv4")
	}
}
