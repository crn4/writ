package fresh

import (
	"testing"
)

var chainID = []byte("writ-test")

func TestRequestRoundTrip(t *testing.T) {
	var n Nonce
	n[3] = 7
	for _, c := range []struct {
		b []byte
		v uint64
	}{{AppendPulseRequest(nil, &n), 2}, {AppendPeerRequest(nil, &n), 3}} {
		v, got, err := DecodeAnyRequest(c.b)
		if err != nil || got != n || v != c.v {
			t.Fatalf("version %d: %v", c.v, err)
		}
	}
	old := append([]byte{0x82, 0x01, 0x58, 0x20}, n[:]...)
	if _, _, err := DecodeAnyRequest(old); err == nil {
		t.Fatal("a version 1 request decoded")
	}
	if _, _, err := DecodeAnyRequest(AppendPulseRequest(nil, &n)[:10]); err == nil {
		t.Fatal("a truncated request decoded")
	}
}

func FuzzDecode(f *testing.F) {
	var n Nonce
	f.Add(AppendPulseRequest(nil, &n))
	f.Add(AppendPeerRequest(nil, &n))
	f.Fuzz(func(t *testing.T, b []byte) {
		if v, n, err := DecodeAnyRequest(b); err == nil {
			want := AppendPulseRequest(nil, &n)
			if v == PeerVersion {
				want = AppendPeerRequest(nil, &n)
			}
			if string(want) != string(b) {
				t.Fatal("request not canonical")
			}
		}
		if s, err := DecodeRuleState(b); err == nil && string(s.Append(nil)) != string(b) {
			t.Fatal("saved rule state not canonical")
		}
	})
}
