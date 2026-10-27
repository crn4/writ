package relay

import (
	"crypto/rand"
	"encoding/binary"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var chain = []byte("writ-test")

func key(t testing.TB, alg sig.Alg) (sig.PrivateKey, op.PubKey) {
	k, err := sig.GenerateKey(alg, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	pk, err := op.NewPubKey(p.Alg(), p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return k, pk
}

func TestFixed(t *testing.T) {
	n := Nonce{1, 2, 3}
	hello := AppendHello(nil)
	if len(hello) != Size || !IsHello(hello) {
		t.Fatalf("hello %x", hello)
	}
	ch := AppendChallenge(nil, &n)
	if len(ch) > len(hello) {
		t.Fatalf("challenge %d bytes for a hello of %d", len(ch), len(hello))
	}
	if got, ok := ParseChallenge(ch); !ok || got != n {
		t.Fatalf("challenge %x %v", got, ok)
	}
	ack := AppendAck(nil, &n)
	if got, ok := ParseAck(ack); !ok || got != n {
		t.Fatalf("ack %x %v", got, ok)
	}
	if _, ok := ParseAck(ch); ok {
		t.Fatal("a challenge reads as an ack")
	}
	if _, ok := ParseChallenge(ack); ok {
		t.Fatal("an ack reads as a challenge")
	}
	if IsHello(ch) || IsHello(ack) {
		t.Fatal("not a hello")
	}
	for _, b := range [][]byte{hello, ch, ack, AppendHeader(nil, &op.KeyID{}), (&Register{}).Append(nil)} {
		if typ := binary.LittleEndian.Uint32(b); typ >= 1 && typ <= 4 {
			t.Fatalf("message type %d is a WireGuard type", typ)
		}
	}
	bad := func(b []byte, i int) []byte { c := append([]byte(nil), b...); c[i] ^= 1; return c }
	for name, b := range map[string][]byte{"short": hello[:Size-1], "padding": bad(hello, Size-1), "magic": bad(hello, 0)} {
		if IsHello(b) {
			t.Errorf("hello %s accepted", name)
		}
	}
	for name, b := range map[string][]byte{"short": ch[:Size-1], "long": append(append([]byte(nil), ch...), 0), "padding": bad(ch, Size-1), "magic": bad(ch, 1)} {
		if _, ok := ParseChallenge(b); ok {
			t.Errorf("challenge %s accepted", name)
		}
	}
}

func TestRegister(t *testing.T) {
	for _, alg := range []sig.Alg{sig.Ed25519, sig.P256} {
		k, pk := key(t, alg)
		other, _ := key(t, alg)
		r := Register{Node: pk, Nonce: Nonce{7}}
		if err := r.Sign(&k, chain, rand.Reader); err != nil {
			t.Fatal(err)
		}
		b := r.Append(nil)
		if !IsRegister(b) {
			t.Fatal("not a register")
		}
		got, err := DecodeRegister(b)
		if err != nil || got.Nonce != r.Nonce || got.Node.ID() != pk.ID() {
			t.Fatalf("decoded %+v %v", got, err)
		}
		pub, op2 := k.Public(), other.Public()
		if !got.Verify(&pub, chain, nil) {
			t.Fatal("valid registration refused")
		}
		if got.Verify(&op2, chain, nil) || got.Verify(&pub, []byte("writ-other"), nil) {
			t.Fatal("registration verified with another key or chain")
		}
		changed := got
		changed.Nonce[0] ^= 1
		if changed.Verify(&pub, chain, nil) {
			t.Fatal("registration for another nonce verified")
		}
		for i := range b {
			if _, err := DecodeRegister(b[:i]); err == nil {
				t.Fatalf("truncated at %d accepted", i)
			}
		}
		if _, err := DecodeRegister(append(append([]byte(nil), b...), 0)); err == nil {
			t.Fatal("trailing byte accepted")
		}
	}
}

func packet(typ byte, n int) []byte {
	p := make([]byte, n)
	p[0] = typ
	return p
}

func TestData(t *testing.T) {
	id := op.KeyID{9, 8, 7}
	for typ, size := range map[byte]int{1: 148, 2: 92, 3: 64, 4: MinPacket} {
		b := append(AppendHeader(nil, &id), packet(typ, size)...)
		got, p, ok := ParseData(b, 1500)
		if !ok || *got != id || len(p) != size || p[0] != typ {
			t.Fatalf("type %d: %v %v %d", typ, got, ok, len(p))
		}
		got[0] = 0xaa
		if b[4] != 0xaa {
			t.Fatal("the id is not rewritten in place")
		}
	}
	for name, b := range map[string][]byte{
		"type 0":   append(AppendHeader(nil, &id), packet(0, MinPacket)...),
		"type 5":   append(AppendHeader(nil, &id), packet(5, MinPacket)...),
		"reserved": append(AppendHeader(nil, &id), append([]byte{4, 0, 1, 0}, make([]byte, MinPacket-4)...)...),
		"short":    append(AppendHeader(nil, &id), packet(4, MinPacket-1)...),
		"long":     append(AppendHeader(nil, &id), packet(4, 1504)...),
		"ragged":   append(AppendHeader(nil, &id), packet(4, 1201)...),
		"tiny":     append(AppendHeader(nil, &id), packet(4, 16)...),
		"init":     append(AppendHeader(nil, &id), packet(1, 92)...),
		"response": append(AppendHeader(nil, &id), packet(2, 148)...),
		"cookie":   append(AppendHeader(nil, &id), packet(3, 92)...),
		"magic":    append(append([]byte{'W', 'R', 'D', 'U'}, id[:]...), packet(4, MinPacket)...),
		"bare":     packet(4, 64),
	} {
		if _, _, ok := ParseData(b, 1500); ok {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNoAllocs(t *testing.T) {
	id := op.KeyID{1}
	b := append(AppendHeader(nil, &id), packet(4, 1200)...)
	n := Nonce{1}
	buf := make([]byte, 0, Size)
	if a := testing.AllocsPerRun(100, func() {
		ParseData(b, 1500)
		ParseChallenge(AppendChallenge(buf[:0], &n))
		IsHello(AppendHello(buf[:0]))
	}); a != 0 {
		t.Fatalf("%v allocations", a)
	}
}

func FuzzParse(f *testing.F) {
	k, pk := key(f, sig.Ed25519)
	r := Register{Node: pk, Nonce: Nonce{3}}
	if err := r.Sign(&k, chain, rand.Reader); err != nil {
		f.Fatal(err)
	}
	id := op.KeyID{1}
	f.Add(r.Append(nil))
	f.Add(AppendHello(nil))
	f.Add(AppendChallenge(nil, &Nonce{1}))
	f.Add(append(AppendHeader(nil, &id), packet(4, MinPacket)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		if r, err := DecodeRegister(b); err == nil {
			if got := r.Append(nil); string(got) != string(b) {
				t.Fatal("register does not round-trip")
			}
		}
		if n, ok := ParseChallenge(b); ok && string(AppendChallenge(nil, &n)) != string(b) {
			t.Fatal("challenge does not round-trip")
		}
		if id, p, ok := ParseData(b, 2000); ok && string(append(AppendHeader(nil, id), p...)) != string(b) {
			t.Fatal("data does not round-trip")
		}
	})
}

func BenchmarkParseData(b *testing.B) {
	id := op.KeyID{1}
	m := append(AppendHeader(nil, &id), packet(4, 1200)...)
	b.ReportAllocs()
	for b.Loop() {
		ParseData(m, 1500)
	}
}
