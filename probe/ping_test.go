package probe

import (
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var chain = []byte("writ-test")

func TestPing(t *testing.T) {
	for _, alg := range []sig.Alg{sig.Ed25519, sig.P256} {
		k, err := sig.GenerateKey(alg, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		other, err := sig.GenerateKey(alg, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		p := Ping{From: op.KeyID{1}, To: op.KeyID{2}, Time: 1_800_000_000, Nonce: Nonce{3}}
		if err := p.Sign(&k, chain, rand.Reader); err != nil {
			t.Fatal(err)
		}
		b := p.Append(nil)
		if len(b) != PingSize || !IsPing(b) {
			t.Fatalf("ping of %d bytes", len(b))
		}
		if typ := binary.LittleEndian.Uint32(b); typ >= 1 && typ <= 4 {
			t.Fatal("a ping reads as WireGuard")
		}
		got, ok := ParsePing(b)
		pub, op2 := k.Public(), other.Public()
		if !ok || got != p || !got.Verify(&pub, chain, nil) {
			t.Fatalf("parsed %+v %v", got, ok)
		}
		if got.Verify(&op2, chain, nil) || got.Verify(&pub, []byte("writ-other"), nil) {
			t.Fatal("verified with another key or chain")
		}
		for name, change := range map[string]func(*Ping){"from": func(p *Ping) { p.From[0] ^= 1 }, "to": func(p *Ping) { p.To[0] ^= 1 }, "nonce": func(p *Ping) { p.Nonce[0] ^= 1 }, "time": func(p *Ping) { p.Time++ }} {
			c := got
			change(&c)
			if c.Verify(&pub, chain, nil) {
				t.Fatalf("a ping with another %s verified", name)
			}
		}
		pong := AppendPong(nil, &p.Nonce)
		if len(pong) > len(b) {
			t.Fatal("a pong is larger than its ping")
		}
		if n, ok := ParsePong(pong); !ok || n != p.Nonce {
			t.Fatal("pong does not round-trip")
		}
		if _, ok := ParsePing(b[:PingSize-1]); ok {
			t.Fatal("a short ping parsed")
		}
		if _, ok := ParsePong(AppendAnswer(nil, &p.Nonce, netip.MustParseAddrPort("192.0.2.1:9"))); ok {
			t.Fatal("a reflector answer reads as a pong")
		}
		if IsAnswer(pong) {
			t.Fatal("a pong reads as a reflector answer")
		}
	}
}

func FuzzPing(f *testing.F) {
	k, _ := sig.GenerateKey(sig.Ed25519, rand.Reader)
	p := Ping{From: op.KeyID{1}, To: op.KeyID{2}, Nonce: Nonce{3}}
	p.Sign(&k, chain, rand.Reader)
	f.Add(p.Append(nil))
	f.Add(AppendPong(nil, &p.Nonce))
	f.Fuzz(func(t *testing.T, b []byte) {
		if p, ok := ParsePing(b); ok && string(p.Append(nil)) != string(b) {
			t.Fatal("ping does not round-trip")
		}
		if n, ok := ParsePong(b); ok && string(AppendPong(nil, &n)) != string(b) {
			t.Fatal("pong does not round-trip")
		}
	})
}
