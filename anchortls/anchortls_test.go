package anchortls

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var (
	chain = []byte("writ-test")
	now   = time.Unix(1_800_000_000, 0)
)

type anchor struct {
	key sig.PrivateKey
	id  op.KeyID
}

func newAnchor(t testing.TB, alg sig.Alg) anchor {
	t.Helper()
	k, err := sig.GenerateKey(alg, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var id op.KeyID
	rand.Read(id[:])
	return anchor{key: k, id: id}
}

func (a *anchor) public() fresh.Anchor { return fresh.Anchor{ID: a.id, Key: a.key.Public()} }

func (a *anchor) cert(t testing.TB, chainID []byte, life time.Duration) tls.Certificate {
	t.Helper()
	c, err := New(&a.key, a.id, chainID, now, now.Add(life), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func selfSigned(t *testing.T, ext []pkix.Extension) *x509.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return selfSignedWith(t, k, ext)
}

func selfSignedWith(t *testing.T, k *ecdsa.PrivateKey, ext []pkix.Extension) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now, NotAfter: now.Add(time.Hour), ExtraExtensions: ext}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func withExtensions(t *testing.T, a *anchor, ext func(binding []byte) []pkix.Extension) *x509.Certificate {
	t.Helper()
	c := a.cert(t, chain, time.Hour)
	b, err := Bound(c.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now, NotAfter: now.Add(time.Hour), ExtraExtensions: ext(b.Append(nil))}
	priv := c.PrivateKey.(crypto.Signer)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), c.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestVerify(t *testing.T) {
	a, b := newAnchor(t, sig.Ed25519), newAnchor(t, sig.P256)
	other := newAnchor(t, sig.Ed25519)
	forged := anchor{key: other.key, id: a.id}
	set := []fresh.Anchor{a.public(), b.public()}
	good := a.cert(t, chain, time.Hour)
	fromP256 := b.cert(t, chain, time.Hour)
	transplanted := a.cert(t, chain, time.Hour)
	transplanted.Leaf.RawSubjectPublicKeyInfo = good.Leaf.RawSubjectPublicKeyInfo[:len(good.Leaf.RawSubjectPublicKeyInfo)-1]
	for _, c := range []struct {
		name string
		cert *x509.Certificate
		set  []fresh.Anchor
		at   time.Time
		want error
	}{
		{"an anchor of the set", good.Leaf, set, now, nil},
		{"a P-256 anchor", fromP256.Leaf, set, now, nil},
		{"an anchor no longer in the set", good.Leaf, []fresh.Anchor{b.public()}, now, ErrAnchor},
		{"another key claiming the anchor", forged.cert(t, chain, time.Hour).Leaf, set, now, ErrAnchor},
		{"another chain", a.cert(t, []byte("other"), time.Hour).Leaf, set, now, ErrChain},
		{"expired", good.Leaf, set, now.Add(time.Hour), ErrExpired},
		{"just before expiry", good.Leaf, set, now.Add(time.Hour - time.Second), nil},
		{"a binding for another key", transplanted.Leaf, set, now, ErrCert},
		{"not Ed25519", selfSigned(t, nil), set, now, ErrCert},
		{"no binding", withExtensions(t, &a, func([]byte) []pkix.Extension { return nil }), set, now, ErrCert},
		{"the binding in a reissued certificate of the same key", withExtensions(t, &a, func(b []byte) []pkix.Extension {
			return []pkix.Extension{{Id: extension, Value: b}}
		}), set, now, nil},
		{"a garbled binding", withExtensions(t, &a, func(b []byte) []pkix.Extension {
			return []pkix.Extension{{Id: extension, Value: b[:len(b)-1]}}
		}), set, now, ErrBinding},
	} {
		if err := Verify(c.cert, chain, c.set, c.at); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func handshake(t *testing.T, server *tls.Certificate, set []fresh.Anchor) error {
	t.Helper()
	sc, cc := net.Pipe()
	defer sc.Close()
	defer cc.Close()
	srv := tls.Server(sc, Server(func() *tls.Certificate { return server }))
	srv.SetDeadline(time.Now().Add(time.Second))
	go func() {
		if srv.Handshake() == nil {
			io.Copy(io.Discard, srv)
		}
		sc.Close()
	}()
	cli := tls.Client(cc, Client(chain, func() ([]fresh.Anchor, error) { return set, nil }, func() time.Time { return now }))
	cli.SetDeadline(time.Now().Add(time.Second))
	err := cli.Handshake()
	if err == nil && cli.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatal("not TLS 1.3")
	}
	return err
}

func TestHandshake(t *testing.T) {
	a, other := newAnchor(t, sig.Ed25519), newAnchor(t, sig.Ed25519)
	cert := a.cert(t, chain, time.Hour)
	if err := handshake(t, &cert, []fresh.Anchor{a.public()}); err != nil {
		t.Fatalf("an anchor of the set: %v", err)
	}
	if err := handshake(t, &cert, []fresh.Anchor{other.public()}); err == nil {
		t.Fatal("connected to an anchor outside the set")
	}
	ecdsaKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(3), NotBefore: now, NotAfter: now.Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecdsaKey.PublicKey, ecdsaKey)
	if err := handshake(t, &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: ecdsaKey}, []fresh.Anchor{a.public()}); err == nil {
		t.Fatal("connected to a certificate without a binding")
	}
}

func TestPEM(t *testing.T) {
	a := newAnchor(t, sig.Ed25519)
	c := a.cert(t, chain, time.Hour)
	cp, kp, err := EncodePEM(&c)
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodePEM(cp, kp)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(back.Leaf, chain, []fresh.Anchor{a.public()}, now); err != nil {
		t.Fatal(err)
	}
}

func FuzzDecode(f *testing.F) {
	a := newAnchor(f, sig.Ed25519)
	c := a.cert(f, chain, time.Hour)
	b, _ := Bound(c.Leaf)
	f.Add(b.Append(nil))
	f.Fuzz(func(t *testing.T, raw []byte) {
		b, err := Decode(raw)
		if err != nil {
			return
		}
		back := b.Append(nil)
		if string(back) != string(raw) {
			t.Fatalf("decoded binding re-encodes differently")
		}
	})
}

func BenchmarkVerify(b *testing.B) {
	a := newAnchor(b, sig.Ed25519)
	c := a.cert(b, chain, time.Hour)
	set := []fresh.Anchor{a.public()}
	b.ReportAllocs()
	for b.Loop() {
		if err := Verify(c.Leaf, chain, set, now); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHandshake(b *testing.B) {
	a := newAnchor(b, sig.Ed25519)
	c := a.cert(b, chain, time.Hour)
	set := []fresh.Anchor{a.public()}
	srvCfg := Server(func() *tls.Certificate { return &c })
	cliCfg := Client(chain, func() ([]fresh.Anchor, error) { return set, nil }, func() time.Time { return now })
	b.ReportAllocs()
	for b.Loop() {
		sc, cc := net.Pipe()
		srv := tls.Server(sc, srvCfg)
		done := make(chan error, 1)
		go func() { done <- srv.Handshake() }()
		if err := tls.Client(cc, cliCfg).Handshake(); err != nil {
			b.Fatal(err)
		}
		if err := <-done; err != nil {
			b.Fatal(err)
		}
		sc.Close()
		cc.Close()
	}
}

func TestBindingMessage(t *testing.T) {
	a := newAnchor(t, sig.Ed25519)
	c := a.cert(t, chain, time.Hour)
	b, err := Bound(c.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	msg := append([]byte("writ/tls\x00"), codec.AppendBytes(nil, chain)...)
	msg = append(msg, a.id[:]...)
	msg = append(msg, b.Key[:]...)
	msg = codec.AppendUint(msg, b.NotAfter)
	pub := a.key.Public()
	if !pub.Verify(msg, &b.Sig) {
		t.Fatal("the binding is not signed over its domain-separated message")
	}
}

func TestBindingOnlyForEd25519(t *testing.T) {
	a := newAnchor(t, sig.Ed25519)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	b := Binding{ChainID: chain, Anchor: a.id, Key: keyHash(spki), NotAfter: uint64(now.Add(time.Hour).Unix())}
	if b.Sig, err = a.key.Sign(rand.Reader, b.message(nil)); err != nil {
		t.Fatal(err)
	}
	cert := selfSignedWith(t, k, []pkix.Extension{{Id: extension, Value: b.Append(nil)}})
	if err := Verify(cert, chain, []fresh.Anchor{a.public()}, now); !errors.Is(err, ErrCert) {
		t.Fatalf("a bound ECDSA certificate: %v", err)
	}
}

func TestPinned(t *testing.T) {
	a, b := newAnchor(t, sig.Ed25519), newAnchor(t, sig.P256)
	pk := b.key.Public()
	opk, err := op.NewPubKey(pk.Alg(), pk.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	b.id = opk.ID()
	pinned, err := Pinned([]genesis.Key{genesis.KeyOf(opk)})
	if err != nil || len(pinned) != 1 || pinned[0].ID != b.id {
		t.Fatalf("pinned %v: %v", pinned, err)
	}
	if _, err := Pinned([]genesis.Key{{Alg: "ed25519", Public: "00"}}); err == nil {
		t.Fatal("a malformed pinned key")
	}
	set := []fresh.Anchor{a.public()}
	both := With(set, pinned)
	if len(both) != 2 || len(set) != 1 || len(With(both, pinned)) != 2 {
		t.Fatalf("with %v", both)
	}
	cert := b.cert(t, chain, time.Hour)
	if err := Verify(cert.Leaf, chain, set, now); !errors.Is(err, ErrAnchor) {
		t.Fatalf("an anchor outside the set: %v", err)
	}
	if err := Verify(cert.Leaf, chain, both, now); err != nil {
		t.Fatalf("a pinned anchor: %v", err)
	}
}
