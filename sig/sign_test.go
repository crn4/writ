package sig

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"math/big"
	"testing"
)

func TestSignRoundTrip(t *testing.T) {
	half := new(big.Int).Rsh(elliptic.P256().Params().N, 1)
	for _, alg := range []Alg{Ed25519, P256} {
		for i := range 64 {
			k, err := GenerateKey(alg, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			again, err := NewPrivateKey(alg, k.AppendSecret(nil))
			if err != nil {
				t.Fatal(err)
			}
			pub, pub2 := k.Public(), again.Public()
			if !bytes.Equal(pub.AppendBytes(nil), pub2.AppendBytes(nil)) {
				t.Fatalf("alg %d: the secret does not give back the public key", alg)
			}
			msg := []byte{byte(i), 'm'}
			s, err := k.Sign(rand.Reader, msg)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := ParsePublicKey(alg, pub.AppendBytes(nil))
			if err != nil || !parsed.Verify(msg, &s) {
				t.Fatalf("alg %d: signature does not verify", alg)
			}
			if parsed.Verify(append(msg, 0), &s) {
				t.Fatalf("alg %d: signature verifies another message", alg)
			}
			if alg == P256 && new(big.Int).SetBytes(s[p256CoordSize:]).Cmp(half) > 0 {
				t.Fatal("high s")
			}
		}
	}
}

func TestSignRFC8032(t *testing.T) {
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	pub, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	want, _ := hex.DecodeString("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
	k, err := NewPrivateKey(Ed25519, seed)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	s, err := k.Sign(rand.Reader, nil)
	if err != nil || !bytes.Equal(p.AppendBytes(nil), pub) || !bytes.Equal(s[:], want) {
		t.Fatalf("RFC 8032 test 1: %x %v", s, err)
	}
}

func TestGenerateUsesTheRandomness(t *testing.T) {
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	want, _ := hex.DecodeString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
	k, err := GenerateKey(Ed25519, bytes.NewReader(seed))
	if err != nil {
		t.Fatal(err)
	}
	if p := k.Public(); !bytes.Equal(p.AppendBytes(nil), want) {
		t.Fatal("the generated key ignores the randomness")
	}
	a, _ := GenerateKey(P256, rand.Reader)
	b, _ := GenerateKey(P256, rand.Reader)
	if bytes.Equal(a.AppendSecret(nil), b.AppendSecret(nil)) {
		t.Fatal("two generated P-256 keys are equal")
	}
}

func TestP256PublicKeyOfOne(t *testing.T) {
	one := make([]byte, SecretSize)
	one[SecretSize-1] = 1
	k, err := NewPrivateKey(P256, one)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := hex.DecodeString("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
	if p := k.Public(); !bytes.Equal(p.AppendBytes(nil), want) {
		t.Fatalf("1·G compressed: %x", p.AppendBytes(nil))
	}
	if !bytes.Equal(k.AppendSecret(nil), one) {
		t.Fatal("the secret does not round trip")
	}
}

func TestZeroKey(t *testing.T) {
	var k PrivateKey
	if got := k.AppendSecret([]byte{7}); !bytes.Equal(got, []byte{7}) {
		t.Fatal("a zero key appended a secret")
	}
	if _, err := k.Sign(rand.Reader, nil); err != ErrAlg {
		t.Fatalf("got %v", err)
	}
}

func TestNewPrivateKeyRejects(t *testing.T) {
	n := elliptic.P256().Params().N.FillBytes(make([]byte, SecretSize))
	for _, c := range []struct {
		alg    Alg
		secret []byte
	}{
		{Ed25519, make([]byte, SecretSize-1)},
		{P256, make([]byte, SecretSize+1)},
		{P256, make([]byte, SecretSize)},
		{P256, n},
		{Alg(9), make([]byte, SecretSize)},
	} {
		if _, err := NewPrivateKey(c.alg, c.secret); err == nil {
			t.Fatalf("alg %d, secret %x: accepted", c.alg, c.secret)
		}
	}
	if _, err := GenerateKey(Alg(9), rand.Reader); err != ErrAlg {
		t.Fatalf("got %v, want %v", err, ErrAlg)
	}
}

func BenchmarkSign(b *testing.B) {
	for _, alg := range []Alg{Ed25519, P256} {
		k, err := GenerateKey(alg, rand.Reader)
		if err != nil {
			b.Fatal(err)
		}
		msg := make([]byte, 300)
		b.Run(map[Alg]string{Ed25519: "Ed25519", P256: "P256"}[alg], func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := k.Sign(rand.Reader, msg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestSignP256Deterministic(t *testing.T) {
	secret := sha256.Sum256([]byte("p256 deterministic"))
	k, err := NewPrivateKey(P256, secret[:])
	if err != nil {
		t.Fatal(err)
	}
	pub := k.Public()
	for _, msg := range [][]byte{nil, []byte("writ"), make([]byte, 1000)} {
		a, err := k.Sign(nil, msg)
		if err != nil {
			t.Fatal(err)
		}
		b, err := k.Sign(nil, msg)
		if err != nil {
			t.Fatal(err)
		}
		if a != b {
			t.Fatal("two signatures with no randomness differ")
		}
		if !pub.Verify(msg, &a) {
			t.Fatal("a deterministic signature does not verify")
		}
		if new(big.Int).SetBytes(a[p256CoordSize:]).Cmp(p256Half) > 0 {
			t.Fatal("a deterministic signature has a high S")
		}
		c, err := k.Sign(rand.Reader, msg)
		if err != nil || c == a || !pub.Verify(msg, &c) {
			t.Fatalf("a randomized signature: %v", err)
		}
	}
	other, err := k.Sign(nil, []byte("other"))
	if err != nil {
		t.Fatal(err)
	}
	same, _ := k.Sign(nil, []byte("writ"))
	if other == same {
		t.Fatal("two messages gave one signature")
	}
}
