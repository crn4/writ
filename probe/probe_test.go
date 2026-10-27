package probe

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func nonce(b byte) Nonce {
	var n Nonce
	for i := range n {
		n[i] = b + byte(i)
	}
	return n
}

func TestRoundTrip(t *testing.T) {
	n := nonce(7)
	req := AppendRequest(nil, &n)
	if len(req) != Size {
		t.Fatalf("request size %d", len(req))
	}
	got, ok := ParseRequest(req)
	if !ok || got != n {
		t.Fatalf("request %x %v", got, ok)
	}
	if IsAnswer(req) {
		t.Fatal("a request reads as an answer")
	}
	for _, from := range []netip.AddrPort{
		netip.MustParseAddrPort("198.51.100.7:51820"),
		netip.MustParseAddrPort("[2001:db8::1]:1"),
	} {
		ans := AppendAnswer(nil, &n, from)
		if len(ans) != Size || len(ans) > len(req) {
			t.Fatalf("answer size %d", len(ans))
		}
		gn, ga, ok := ParseAnswer(ans)
		if !ok || gn != n || ga != from {
			t.Fatalf("answer %x %v %v", gn, ga, ok)
		}
		if _, ok := ParseRequest(ans); ok {
			t.Fatal("an answer reads as a request")
		}
	}
}

func TestNotWireGuard(t *testing.T) {
	n := nonce(1)
	for _, b := range [][]byte{AppendRequest(nil, &n), AppendAnswer(nil, &n, netip.MustParseAddrPort("192.0.2.1:9"))} {
		if typ := binary.LittleEndian.Uint32(b); typ >= 1 && typ <= 4 {
			t.Fatalf("message type %d is a WireGuard type", typ)
		}
	}
}

func TestRefuses(t *testing.T) {
	n := nonce(3)
	req := AppendRequest(nil, &n)
	ans := AppendAnswer(nil, &n, netip.MustParseAddrPort("192.0.2.1:9"))
	mut := func(b []byte, f func([]byte) []byte) []byte { return f(append([]byte(nil), b...)) }
	for name, b := range map[string][]byte{
		"short":   req[:Size-1],
		"long":    append(append([]byte(nil), req...), 0),
		"magic":   mut(req, func(b []byte) []byte { b[0] ^= 1; return b }),
		"padding": mut(req, func(b []byte) []byte { b[Size-1] = 1; return b }),
		"empty":   nil,
	} {
		if _, ok := ParseRequest(b); ok {
			t.Errorf("request %s accepted", name)
		}
	}
	for name, b := range map[string][]byte{
		"short":   ans[:Size-1],
		"long":    append(append([]byte(nil), ans...), 0),
		"magic":   mut(ans, func(b []byte) []byte { b[3] ^= 1; return b }),
		"padding": mut(ans, func(b []byte) []byte { b[Size-1] = 1; return b }),
		"request": req,
	} {
		if _, _, ok := ParseAnswer(b); ok {
			t.Errorf("answer %s accepted", name)
		}
	}
}

func TestNoAllocs(t *testing.T) {
	n := nonce(5)
	from := netip.MustParseAddrPort("198.51.100.7:51820")
	buf := make([]byte, 0, Size)
	req := AppendRequest(nil, &n)
	ans := AppendAnswer(nil, &n, from)
	if a := testing.AllocsPerRun(100, func() {
		ParseRequest(req)
		ParseAnswer(ans)
		AppendAnswer(buf[:0], &n, from)
		AppendRequest(buf[:0], &n)
	}); a != 0 {
		t.Fatalf("%v allocations", a)
	}
}

func FuzzParse(f *testing.F) {
	n := nonce(9)
	f.Add(AppendRequest(nil, &n))
	f.Add(AppendAnswer(nil, &n, netip.MustParseAddrPort("192.0.2.1:9")))
	f.Fuzz(func(t *testing.T, b []byte) {
		if n, ok := ParseRequest(b); ok {
			if got := AppendRequest(nil, &n); string(got) != string(b) {
				t.Fatalf("request does not round-trip")
			}
		}
		if n, a, ok := ParseAnswer(b); ok {
			if got := AppendAnswer(nil, &n, a); string(got) != string(b) {
				t.Fatalf("answer does not round-trip")
			}
		}
	})
}

func BenchmarkParseAnswer(b *testing.B) {
	n := nonce(5)
	ans := AppendAnswer(nil, &n, netip.MustParseAddrPort("198.51.100.7:51820"))
	b.ReportAllocs()
	for b.Loop() {
		ParseAnswer(ans)
	}
}
