package sig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
)

var testMsg = []byte("writ/op/grant\x00example operation bytes")

func ed25519Pair(t testing.TB) (PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParsePublicKey(Ed25519, pub)
	if err != nil {
		t.Fatal(err)
	}
	return k, priv
}

func signEd25519(priv ed25519.PrivateKey, msg []byte) Signature {
	var s Signature
	copy(s[:], ed25519.Sign(priv, msg))
	return s
}

func p256Pair(t testing.TB) (PublicKey, *ecdsa.PrivateKey) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParsePublicKey(P256, elliptic.MarshalCompressed(elliptic.P256(), priv.X, priv.Y))
	if err != nil {
		t.Fatal(err)
	}
	return k, priv
}

func signP256(t testing.TB, priv *ecdsa.PrivateKey, msg []byte, highS bool) Signature {
	t.Helper()
	digest := sha256Sum(msg)
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	n := elliptic.P256().Params().N
	half := new(big.Int).Rsh(n, 1)
	if (s.Cmp(half) > 0) != highS {
		s.Sub(n, s)
	}
	var out Signature
	r.FillBytes(out[:p256CoordSize])
	s.FillBytes(out[p256CoordSize:])
	return out
}

func TestEd25519(t *testing.T) {
	k, priv := ed25519Pair(t)
	other, _ := ed25519Pair(t)
	s := signEd25519(priv, testMsg)
	cases := []struct {
		name string
		key  *PublicKey
		msg  []byte
		want bool
	}{
		{"valid", &k, testMsg, true},
		{"other message", &k, []byte("other"), false},
		{"other key", &other, testMsg, false},
	}
	for _, c := range cases {
		if got := c.key.Verify(c.msg, &s); got != c.want {
			t.Errorf("%s: Verify = %v", c.name, got)
		}
	}
	bad := s
	bad[0] ^= 1
	if k.Verify(testMsg, &bad) {
		t.Error("corrupted signature accepted")
	}
}

func TestP256(t *testing.T) {
	k, priv := p256Pair(t)
	other, _ := p256Pair(t)
	low := signP256(t, priv, testMsg, false)
	high := signP256(t, priv, testMsg, true)
	cases := []struct {
		name string
		key  *PublicKey
		msg  []byte
		sig  Signature
		want bool
	}{
		{"valid low-s", &k, testMsg, low, true},
		{"high-s rejected", &k, testMsg, high, false},
		{"other message", &k, []byte("other"), low, false},
		{"other key", &other, testMsg, low, false},
		{"zero signature", &k, testMsg, Signature{}, false},
	}
	for _, c := range cases {
		if got := c.key.Verify(c.msg, &c.sig); got != c.want {
			t.Errorf("%s: Verify = %v", c.name, got)
		}
	}
}

func TestP256LeadingZeroIntegers(t *testing.T) {
	k, priv := p256Pair(t)
	var zeroR, zeroS bool
	for i := 0; !zeroR || !zeroS; i++ {
		msg := []byte{byte(i), byte(i >> 8), byte(i >> 16)}
		s := signP256(t, priv, msg, false)
		zeroR = zeroR || s[0] == 0
		zeroS = zeroS || s[p256CoordSize] == 0
		if !k.Verify(msg, &s) {
			t.Fatalf("valid signature %x rejected", s)
		}
	}
}

func TestP256HighSBoundary(t *testing.T) {
	k, _ := p256Pair(t)
	n := elliptic.P256().Params().N
	half := new(big.Int).Rsh(n, 1)
	var s Signature
	s[p256CoordSize-1] = 1
	new(big.Int).Add(half, big.NewInt(1)).FillBytes(s[p256CoordSize:])
	if k.Verify(testMsg, &s) {
		t.Fatal("s = n/2 + 1 accepted")
	}
	var want [p256CoordSize]byte
	half.FillBytes(want[:])
	if want != p256HalfOrder {
		t.Fatal("half order constant mismatch")
	}
}

func TestDERSignatureMatchesASN1(t *testing.T) {
	values := [][]byte{
		{0x01},
		{0x7f},
		{0x80},
		{0x00, 0x00, 0x01},
		{0x00, 0x80, 0x00},
		bytes.Repeat([]byte{0xff}, p256CoordSize),
		append([]byte{0x00}, bytes.Repeat([]byte{0x7f}, p256CoordSize-1)...),
	}
	for _, r := range values {
		for _, s := range values {
			want, err := asn1.Marshal(struct{ R, S *big.Int }{new(big.Int).SetBytes(r), new(big.Int).SetBytes(s)})
			if err != nil {
				t.Fatal(err)
			}
			if got := appendDERSignature(nil, r, s); !bytes.Equal(got, want) {
				t.Errorf("r=%x s=%x: got %x, want %x", r, s, got, want)
			}
		}
	}
}

func TestParseRejects(t *testing.T) {
	nonCanonicalIdentity := make([]byte, 32)
	nonCanonicalIdentity[0] = 0xee
	for i := 1; i < 31; i++ {
		nonCanonicalIdentity[i] = 0xff
	}
	nonCanonicalIdentity[31] = 0x7f
	offCurve := make([]byte, 33)
	offCurve[0] = 2
	for i := 1; i < 33; i++ {
		offCurve[i] = 0xff
	}
	cases := []struct {
		name string
		alg  Alg
		raw  []byte
		want error
	}{
		{"unknown alg", 0, make([]byte, 32), ErrAlg},
		{"ed25519 short", Ed25519, make([]byte, 31), ErrKey},
		{"ed25519 non-canonical", Ed25519, nonCanonicalIdentity, ErrKey},
		{"p256 short", P256, make([]byte, 32), ErrKey},
		{"p256 uncompressed prefix", P256, append([]byte{4}, make([]byte, 32)...), ErrKey},
		{"p256 off curve", P256, offCurve, ErrKey},
	}
	for _, c := range cases {
		if _, err := ParsePublicKey(c.alg, c.raw); err != c.want {
			t.Errorf("%s: err = %v, want %v", c.name, err, c.want)
		}
	}
}

func TestEd25519NonCanonicalKeyRejected(t *testing.T) {
	canonical := make([]byte, 32)
	canonical[0] = 3
	if _, err := ParsePublicKey(Ed25519, canonical); err != nil {
		t.Fatalf("y = 3: %v", err)
	}
	nonCanonical := make([]byte, 32)
	nonCanonical[0] = 0xf0
	for i := 1; i < 31; i++ {
		nonCanonical[i] = 0xff
	}
	nonCanonical[31] = 0x7f
	if _, err := ParsePublicKey(Ed25519, nonCanonical); err != ErrKey {
		t.Fatalf("y = p + 3, the same point as y = 3: err = %v, want %v", err, ErrKey)
	}
}

func TestEd25519SmallOrderRejected(t *testing.T) {
	for _, h := range []string{
		"0100000000000000000000000000000000000000000000000000000000000000",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0000000000000000000000000000000000000000000000000000000000000080",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
	} {
		raw, _ := hex.DecodeString(h)
		if _, err := ParsePublicKey(Ed25519, raw); err != ErrKey {
			t.Errorf("%s: err = %v", h, err)
		}
	}
}

func TestBytesRoundTrip(t *testing.T) {
	ed, _ := ed25519Pair(t)
	p, _ := p256Pair(t)
	for _, k := range []PublicKey{ed, p} {
		again, err := ParsePublicKey(k.Alg(), k.AppendBytes(nil))
		if err != nil || string(again.AppendBytes(nil)) != string(k.AppendBytes(nil)) {
			t.Errorf("alg %d: round trip failed: %v", k.Alg(), err)
		}
	}
}

func BenchmarkVerifyEd25519(b *testing.B) {
	k, priv := ed25519Pair(b)
	s := signEd25519(priv, testMsg)
	b.ReportAllocs()
	for b.Loop() {
		if !k.Verify(testMsg, &s) {
			b.Fatal("rejected")
		}
	}
}

func BenchmarkVerifyP256(b *testing.B) {
	k, priv := p256Pair(b)
	s := signP256(b, priv, testMsg, false)
	b.ReportAllocs()
	for b.Loop() {
		if !k.Verify(testMsg, &s) {
			b.Fatal("rejected")
		}
	}
}

func BenchmarkParseP256(b *testing.B) {
	k, _ := p256Pair(b)
	raw := k.AppendBytes(nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ParsePublicKey(P256, raw); err != nil {
			b.Fatal(err)
		}
	}
}

func sha256Sum(msg []byte) [32]byte {
	return sha256.Sum256(msg)
}

func TestWipe(t *testing.T) {
	for _, alg := range []Alg{Ed25519, P256} {
		k, err := GenerateKey(alg, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		seed := k.ed
		var words []big.Word
		if k.p256 != nil {
			words = k.p256.D.Bits()
		}
		k.Wipe()
		for _, w := range words {
			if w != 0 {
				t.Fatal("p256: the scalar stays in memory")
			}
		}
		if _, err := k.Sign(rand.Reader, []byte("m")); !errors.Is(err, ErrAlg) {
			t.Fatalf("%v: a wiped key signs: %v", alg, err)
		}
		for _, b := range seed {
			if b != 0 {
				t.Fatalf("%v: the seed stays in memory", alg)
			}
		}
	}
}
