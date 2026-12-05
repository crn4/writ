package delegation

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func key(t testing.TB, alg sig.Alg) (sig.PrivateKey, op.PubKey) {
	t.Helper()
	k, err := sig.GenerateKey(alg, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	pub, err := op.NewPubKey(alg, p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return k, pub
}

func sample(t testing.TB, alg sig.Alg) (Delegation, sig.PrivateKey) {
	t.Helper()
	pk, pool := key(t, alg)
	_, member := key(t, alg)
	d := Delegation{ChainID: []byte("writ-test"), Pool: pool, Member: member, WireGuard: [32]byte{9, 9}, NotAfter: 1_800_007_200,
		TrustHeight: 42, TrustHash: [32]byte{0xab}, Label: []byte("ci job #17 / main")}
	if err := d.Sign(&pk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return d, pk
}

func largest(t testing.TB) (Delegation, sig.PrivateKey) {
	t.Helper()
	pk, pool := key(t, sig.P256)
	_, member := key(t, sig.P256)
	d := Delegation{ChainID: bytes.Repeat([]byte{'c'}, op.MaxChainID), Pool: pool, Member: member, WireGuard: [32]byte{1},
		NotAfter: math.MaxUint64, TrustHeight: math.MaxUint64, TrustHash: [32]byte{2}, Label: bytes.Repeat([]byte{'~'}, MaxLabel)}
	if err := d.Sign(&pk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return d, pk
}

func TestRoundTrip(t *testing.T) {
	ed, _ := sample(t, sig.Ed25519)
	p256, _ := sample(t, sig.P256)
	big, _ := largest(t)
	empty, ek := sample(t, sig.Ed25519)
	empty.Label = nil
	if err := empty.Sign(&ek, rand.Reader); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		d    Delegation
	}{{"ed25519", ed}, {"p256", p256}, {"largest", big}, {"no label", empty}} {
		b := tc.d.Append(nil)
		if len(b) > MaxSize || IntroduceMagicSize+op.KeyIDSize+CookieSize+NonceSize+len(b)+sig.SignatureSize > IntroduceSize {
			t.Fatalf("%s: %d bytes do not fit the introduce budget", tc.name, len(b))
		}
		var got Delegation
		if err := got.Decode(b); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !bytes.Equal(got.Append(nil), b) {
			t.Fatalf("%s: re-encoding differs", tc.name)
		}
		if err := got.Verify(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got.NotAfter != tc.d.NotAfter || got.TrustHeight != tc.d.TrustHeight || got.TrustHash != tc.d.TrustHash ||
			got.WireGuard != tc.d.WireGuard || !bytes.Equal(got.Label, tc.d.Label) || got.Member.ID() != tc.d.Member.ID() {
			t.Fatalf("%s: decoded %+v", tc.name, got)
		}
	}
	if MaxSize != 380 {
		t.Fatalf("MaxSize is %d, documented as 380", MaxSize)
	}
	if n := len(big.Append(nil)); n != 346 {
		t.Fatalf("the largest delegation is %d bytes, documented as 346", n)
	}
}

type parts struct {
	outer  []byte
	fields [fields][]byte
	sig    []byte
	tail   []byte
}

func split(d *Delegation) parts {
	p := parts{outer: codec.AppendArray(nil, 2), sig: codec.AppendBytes(nil, d.Signature[:])}
	p.fields[0] = codec.AppendBytes(nil, d.ChainID)
	p.fields[1] = d.Pool.Append(nil)
	p.fields[2] = d.Member.Append(nil)
	p.fields[3] = codec.AppendBytes(nil, d.WireGuard[:])
	p.fields[4] = codec.AppendUint(nil, d.NotAfter)
	p.fields[5] = codec.AppendUint(nil, d.TrustHeight)
	p.fields[6] = codec.AppendBytes(nil, d.TrustHash[:])
	p.fields[7] = codec.AppendLabel(nil, d.Label)
	return p
}

func (p parts) join(n uint64) []byte {
	b := append([]byte(nil), p.outer...)
	b = codec.AppendArray(b, n)
	for _, f := range p.fields {
		b = append(b, f...)
	}
	return append(append(b, p.sig...), p.tail...)
}

func TestDecodeRejects(t *testing.T) {
	d, _ := sample(t, sig.Ed25519)
	big, _ := largest(t)
	text := func(b []byte) []byte { return codec.AppendLabel(nil, b) }
	for _, tc := range []struct {
		name string
		edit func(p *parts)
		n    uint64
		from *Delegation
		want error
	}{
		{"over the budget", func(p *parts) { p.tail = make([]byte, MaxSize-346+1) }, fields, &big, ErrSize},
		{"trailing", func(p *parts) { p.tail = []byte{0} }, fields, nil, codec.ErrTrailing},
		{"outer of three", func(p *parts) { p.outer = codec.AppendArray(nil, 3) }, fields, nil, codec.ErrLength},
		{"body of nine", func(p *parts) {}, fields + 1, nil, codec.ErrLength},
		{"no chain id", func(p *parts) { p.fields[0] = codec.AppendBytes(nil, nil) }, fields, nil, ErrValue},
		{"long chain id", func(p *parts) { p.fields[0] = codec.AppendBytes(nil, make([]byte, op.MaxChainID+1)) }, fields, nil, ErrValue},
		{"pool alg", func(p *parts) { p.fields[1] = op.PubKey{Alg: 3, Bytes: make([]byte, 32)}.Append(nil) }, fields, nil, op.ErrKey},
		{"member size", func(p *parts) { p.fields[2] = op.PubKey{Alg: sig.Ed25519, Bytes: make([]byte, 33)}.Append(nil) }, fields, nil, op.ErrKey},
		{"member is pool", func(p *parts) { p.fields[2] = p.fields[1] }, fields, nil, ErrValue},
		{"short wireguard", func(p *parts) { p.fields[3] = codec.AppendBytes(nil, make([]byte, 31)) }, fields, nil, codec.ErrLength},
		{"zero wireguard", func(p *parts) { p.fields[3] = codec.AppendBytes(nil, make([]byte, 32)) }, fields, nil, ErrValue},
		{"zero not after", func(p *parts) { p.fields[4] = codec.AppendUint(nil, 0) }, fields, nil, ErrValue},
		{"zero trust height", func(p *parts) { p.fields[5] = codec.AppendUint(nil, 0) }, fields, nil, ErrValue},
		{"long not after head", func(p *parts) { p.fields[4] = []byte{0x1b, 0, 0, 0, 0, 0, 0, 0, 5} }, fields, nil, codec.ErrNonCanonical},
		{"short trust hash", func(p *parts) { p.fields[6] = codec.AppendBytes(nil, make([]byte, 31)) }, fields, nil, codec.ErrLength},
		{"label as bytes", func(p *parts) { p.fields[7] = codec.AppendBytes(nil, []byte("x")) }, fields, nil, codec.ErrType},
		{"label of 65", func(p *parts) { p.fields[7] = text(bytes.Repeat([]byte{'a'}, MaxLabel+1)) }, fields, nil, ErrLabel},
		{"label newline", func(p *parts) { p.fields[7] = text([]byte("a\nb")) }, fields, nil, ErrLabel},
		{"label del", func(p *parts) { p.fields[7] = text([]byte{0x7f}) }, fields, nil, ErrLabel},
		{"label utf-8", func(p *parts) { p.fields[7] = text([]byte("é")) }, fields, nil, ErrLabel},
		{"short signature", func(p *parts) { p.sig = codec.AppendBytes(nil, make([]byte, 63)) }, fields, nil, codec.ErrLength},
		{"no signature", func(p *parts) { p.sig = nil }, fields, nil, codec.ErrShort},
	} {
		from := &d
		if tc.from != nil {
			from = tc.from
		}
		p := split(from)
		if !bytes.Equal(p.join(fields), from.Append(nil)) {
			t.Fatal("the test encoder differs from Append")
		}
		tc.edit(&p)
		var got Delegation
		if err := got.Decode(p.join(tc.n)); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if err := new(Delegation).Decode(nil); !errors.Is(err, codec.ErrShort) {
		t.Fatalf("empty input: %v", err)
	}
}

func TestVerifyRejects(t *testing.T) {
	d, pk := sample(t, sig.Ed25519)
	other, _ := key(t, sig.Ed25519)
	identity := append([]byte{1}, make([]byte, 31)...)
	opDomain := []byte("writ/op\x00")
	for _, tc := range []struct {
		name string
		edit func(x *Delegation)
	}{
		{"label changed", func(x *Delegation) { x.Label = []byte("other") }},
		{"not after changed", func(x *Delegation) { x.NotAfter++ }},
		{"wireguard changed", func(x *Delegation) { x.WireGuard[0] ^= 1 }},
		{"trust hash changed", func(x *Delegation) { x.TrustHash[31] ^= 1 }},
		{"signed by another key", func(x *Delegation) {
			x.Signature, _ = other.Sign(rand.Reader, x.AppendSigned(nil))
		}},
		{"signed under the op domain", func(x *Delegation) {
			x.Signature, _ = pk.Sign(rand.Reader, x.appendBody(append([]byte(nil), opDomain...)))
		}},
		{"signed without a domain", func(x *Delegation) {
			x.Signature, _ = pk.Sign(rand.Reader, x.appendBody(nil))
		}},
		{"member not a point", func(x *Delegation) {
			x.Member = op.PubKey{Alg: sig.Ed25519, Bytes: identity}
			x.Signature, _ = pk.Sign(rand.Reader, x.AppendSigned(nil))
		}},
		{"pool not a point", func(x *Delegation) { x.Pool = op.PubKey{Alg: sig.Ed25519, Bytes: identity} }},
	} {
		x := d
		x.Label = append([]byte(nil), d.Label...)
		tc.edit(&x)
		var got Delegation
		if err := got.Decode(x.Append(nil)); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if err := got.Verify(); err == nil {
			t.Fatalf("%s: verified", tc.name)
		}
	}
	if err := d.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestSignRejects(t *testing.T) {
	d, pk := sample(t, sig.Ed25519)
	other, _ := key(t, sig.Ed25519)
	p256, _ := key(t, sig.P256)
	for _, tc := range []struct {
		name string
		k    *sig.PrivateKey
		edit func(x *Delegation)
		want error
	}{
		{"another key", &other, func(*Delegation) {}, ErrKey},
		{"another algorithm", &p256, func(*Delegation) {}, ErrKey},
		{"long label", &pk, func(x *Delegation) { x.Label = bytes.Repeat([]byte{'a'}, MaxLabel+1) }, ErrLabel},
		{"control in label", &pk, func(x *Delegation) { x.Label = []byte{'a', 0} }, ErrLabel},
		{"long chain id", &pk, func(x *Delegation) { x.ChainID = make([]byte, op.MaxChainID+1) }, ErrValue},
		{"member is pool", &pk, func(x *Delegation) { x.Member = x.Pool }, ErrValue},
		{"zero trust height", &pk, func(x *Delegation) { x.TrustHeight = 0 }, ErrValue},
	} {
		x := d
		tc.edit(&x)
		if err := x.Sign(tc.k, rand.Reader); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestDecodeAllocs(t *testing.T) {
	d, _ := largest(t)
	b := d.Append(nil)
	var got Delegation
	if n := testing.AllocsPerRun(100, func() {
		if err := got.Decode(b); err != nil {
			t.Fatal(err)
		}
	}); n != 0 {
		t.Fatalf("Decode allocates %v times", n)
	}
}

func BenchmarkDecode(b *testing.B) {
	d, _ := largest(b)
	buf := d.Append(nil)
	var got Delegation
	b.ReportAllocs()
	for b.Loop() {
		if err := got.Decode(buf); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	d, _ := sample(b, sig.Ed25519)
	b.ReportAllocs()
	for b.Loop() {
		if err := d.Verify(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyP256(b *testing.B) {
	d, _ := sample(b, sig.P256)
	b.ReportAllocs()
	for b.Loop() {
		if err := d.Verify(); err != nil {
			b.Fatal(err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	d, _ := sample(f, sig.Ed25519)
	big, _ := largest(f)
	f.Add(d.Append(nil))
	f.Add(big.Append(nil))
	f.Add([]byte{0x82})
	f.Fuzz(func(t *testing.T, b []byte) {
		var got Delegation
		if err := got.Decode(b); err != nil {
			return
		}
		if len(b) > MaxSize || !ValidLabel(got.Label) {
			t.Fatalf("accepted %d bytes with label %q", len(b), got.Label)
		}
		if !bytes.Equal(got.Append(nil), b) {
			t.Fatalf("not canonical: %x", b)
		}
		_ = got.Verify()
	})
}
