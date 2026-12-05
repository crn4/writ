package endpoint

import (
	"bytes"
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var chain = []byte("writ-test")

func keyOf(t testing.TB, alg sig.Alg) (sig.PrivateKey, op.PubKey) {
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

func public(t testing.TB, k op.PubKey) *sig.PublicKey {
	p, err := sig.ParsePublicKey(k.Alg, k.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return &p
}

func addrs(s ...string) []netip.AddrPort {
	out := make([]netip.AddrPort, len(s))
	for i := range s {
		out[i] = netip.MustParseAddrPort(s[i])
	}
	return out
}

func recordOf(t testing.TB, alg sig.Alg) (sig.PrivateKey, Record) {
	k, pk := keyOf(t, alg)
	r := Record{Node: pk, Seq: 7, Height: 42, HeaderHash: [32]byte{1, 2, 3}}
	if err := r.SetAddrs(addrs("203.0.113.5:51820", "[2001:db8::5]:51820")); err != nil {
		t.Fatal(err)
	}
	if err := r.Sign(&k, chain, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return k, r
}

func TestRecordRoundTrip(t *testing.T) {
	for _, alg := range []sig.Alg{sig.Ed25519, sig.P256} {
		_, r := recordOf(t, alg)
		b := r.Append(nil)
		got, err := DecodeRecord(b)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Append(nil), b) || !got.Verify(public(t, got.Node), chain, nil) {
			t.Fatalf("alg %d: the decoded record differs or does not verify", alg)
		}
		if a := got.Addrs(); len(a) != 2 || a[0] != netip.MustParseAddrPort("203.0.113.5:51820") || !a[0].Addr().Is4() {
			t.Fatalf("addresses %v", a)
		}
	}
}

func TestRecordVerifyRefuses(t *testing.T) {
	_, r := recordOf(t, sig.Ed25519)
	_, other := keyOf(t, sig.Ed25519)
	k := public(t, r.Node)
	if r.Verify(public(t, other), chain, nil) {
		t.Fatal("a record verifies under another node's key")
	}
	for name, change := range map[string]func(r *Record) []byte{
		"chain":  func(r *Record) []byte { return []byte("writ-other") },
		"seq":    func(r *Record) []byte { r.Seq++; return chain },
		"height": func(r *Record) []byte { r.Height++; return chain },
		"header": func(r *Record) []byte { r.HeaderHash[0] ^= 1; return chain },
		"node":   func(r *Record) []byte { r.Node = other; return chain },
		"addrs":  func(r *Record) []byte { r.addrs[0] = netip.MustParseAddrPort("203.0.113.6:51820"); return chain },
		"fewer":  func(r *Record) []byte { r.n--; return chain },
	} {
		c := r
		if c.Verify(k, change(&c), nil) {
			t.Errorf("%s: a changed record verifies", name)
		}
	}
}

func TestDomains(t *testing.T) {
	k, r := recordOf(t, sig.Ed25519)
	q := Query{Node: r.Node, Height: r.Height, HeaderHash: r.HeaderHash}
	if err := q.Sign(&k, chain, rand.Reader); err != nil {
		t.Fatal(err)
	}
	q.Sig, r.Sig = r.Sig, q.Sig
	if q.Verify(public(t, q.Node), chain, nil) || r.Verify(public(t, r.Node), chain, nil) {
		t.Fatal("a signature crosses between records and queries")
	}
}

func TestSetAddrsRefuses(t *testing.T) {
	var r Record
	for name, a := range map[string][]netip.AddrPort{
		"zero port":    addrs("203.0.113.5:0"),
		"unspecified":  addrs("0.0.0.0:51820"),
		"this network": addrs("0.1.2.3:51820"),
		"reserved":     addrs("240.0.0.1:51820"),
		"broadcast":    addrs("255.255.255.255:51820"),
		"multicast":    addrs("[ff02::1]:51820"),
		"link-local 4": addrs("169.254.1.1:51820"),
		"link-local 6": addrs("[fe80::1]:51820"),
		"mapped":       addrs("[::ffff:203.0.113.5]:51820"),
		"zone":         addrs("[fe80::1%en0]:51820"),
		"duplicate":    addrs("203.0.113.5:51820", "203.0.113.5:51820"),
		"too many":     addrs("1.0.0.1:1", "1.0.0.2:1", "1.0.0.3:1", "1.0.0.4:1", "1.0.0.5:1", "1.0.0.6:1", "1.0.0.7:1", "1.0.0.8:1", "1.0.0.9:1"),
		"invalid":      {{}},
	} {
		if err := r.SetAddrs(a); !errors.Is(err, ErrAddrs) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func mapped(a, b, c, d byte, port uint16) []byte {
	return []byte{10: 0xff, 11: 0xff, 12: a, 13: b, 14: c, 15: d, 16: byte(port >> 8), 17: byte(port)}
}

func TestDecodeRecordRefuses(t *testing.T) {
	_, r := recordOf(t, sig.Ed25519)
	body := func(version, height uint64, addrs ...[]byte) []byte {
		b := codec.AppendUint(codec.AppendArray(codec.AppendArray(nil, 2), 6), version)
		b = r.Node.Append(b)
		b = codec.AppendUint(codec.AppendUint(b, r.Seq), height)
		b = codec.AppendBytes(b, r.HeaderHash[:])
		b = codec.AppendArray(b, uint64(len(addrs)))
		for _, a := range addrs {
			b = codec.AppendBytes(b, a)
		}
		return codec.AppendBytes(b, r.Sig[:])
	}
	good := mapped(203, 0, 113, 5, 51820)
	if _, err := DecodeRecord(body(wireVersion, 42, good)); err != nil {
		t.Fatalf("the reference encoding: %v", err)
	}
	many := make([][]byte, MaxAddrs+1)
	for i := range many {
		many[i] = mapped(1, 0, 0, byte(i+1), 1)
	}
	for name, b := range map[string][]byte{
		"version":     body(2, 42, good),
		"height":      body(wireVersion, 0, good),
		"zero port":   body(wireVersion, 42, mapped(203, 0, 113, 5, 0)),
		"unspecified": body(wireVersion, 42, mapped(0, 0, 0, 0, 1)),
		"broadcast":   body(wireVersion, 42, mapped(255, 255, 255, 255, 1)),
		"multicast":   body(wireVersion, 42, append([]byte{0xff, 2, 15: 1}, 0, 1)),
		"link-local":  body(wireVersion, 42, append([]byte{0xfe, 0x80, 15: 1}, 0, 1)),
		"short":       body(wireVersion, 42, good[:17]),
		"duplicate":   body(wireVersion, 42, good, good),
		"too many":    body(wireVersion, 42, many...),
		"trailing":    append(body(wireVersion, 42, good), 0),
		"truncated":   body(wireVersion, 42, good)[:40],
	} {
		if _, err := DecodeRecord(b); !errors.Is(err, ErrWire) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestQueryRoundTrip(t *testing.T) {
	for _, alg := range []sig.Alg{sig.Ed25519, sig.P256} {
		k, pk := keyOf(t, alg)
		q := Query{Node: pk, Height: 9, HeaderHash: [32]byte{9}, Targets: []op.KeyID{{3}, {1}, {2}, {1}}}
		if err := q.Sign(&k, chain, rand.Reader); err != nil {
			t.Fatal(err)
		}
		if len(q.Targets) != 3 || q.Targets[0] != (op.KeyID{1}) || q.Targets[2] != (op.KeyID{3}) {
			t.Fatalf("signing did not order the targets: %v", q.Targets)
		}
		b := q.Append(nil)
		got, err := DecodeQuery(b, 3)
		if err != nil || !got.Verify(public(t, got.Node), chain, nil) || !bytes.Equal(got.Append(nil), b) {
			t.Fatalf("round trip: %v", err)
		}
		if _, err := DecodeQuery(b, 2); !errors.Is(err, ErrWire) {
			t.Fatalf("more targets than allowed: %v", err)
		}
		got.Targets[0][0] ^= 0x80
		if got.Verify(public(t, got.Node), chain, nil) {
			t.Fatal("a changed target verifies")
		}
	}
	k, pk := keyOf(t, sig.Ed25519)
	if err := (&Query{Node: pk, Height: 1, Targets: []op.KeyID{{}}}).Sign(&k, chain, rand.Reader); !errors.Is(err, ErrTargets) {
		t.Fatalf("signed a query for the root key: %v", err)
	}
}

func TestDecodeQueryRefuses(t *testing.T) {
	_, pk := keyOf(t, sig.Ed25519)
	body := func(arity, version, height uint64, targets ...op.KeyID) []byte {
		b := codec.AppendUint(codec.AppendArray(codec.AppendArray(nil, 2), arity), version)
		b = pk.Append(b)
		b = codec.AppendUint(b, height)
		b = codec.AppendBytes(b, make([]byte, 32))
		b = codec.AppendArray(b, uint64(len(targets)))
		for i := range targets {
			b = codec.AppendBytes(b, targets[i][:])
		}
		return codec.AppendBytes(b, make([]byte, sig.SignatureSize))
	}
	if _, err := DecodeQuery(body(5, wireVersion, 1, op.KeyID{1}, op.KeyID{2}), 4); err != nil {
		t.Fatalf("the reference encoding: %v", err)
	}
	badKey := codec.AppendUint(codec.AppendArray(codec.AppendArray(nil, 2), 5), wireVersion)
	badKey = codec.AppendBytes(codec.AppendUint(codec.AppendArray(badKey, 2), uint64(sig.Ed25519)), make([]byte, 31))
	for name, b := range map[string][]byte{
		"arity":     body(4, wireVersion, 1),
		"version":   body(5, 2, 1),
		"height":    body(5, wireVersion, 0),
		"root":      body(5, wireVersion, 1, op.KeyID{}),
		"duplicate": body(5, wireVersion, 1, op.KeyID{1}, op.KeyID{1}),
		"unordered": body(5, wireVersion, 1, op.KeyID{2}, op.KeyID{1}),
		"key":       badKey,
		"trailing":  append(body(5, wireVersion, 1), 0),
		"truncated": body(5, wireVersion, 1)[:30],
	} {
		if _, err := DecodeQuery(b, 4); !errors.Is(err, ErrWire) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAnswer(t *testing.T) {
	_, a := recordOf(t, sig.Ed25519)
	_, b := recordOf(t, sig.P256)
	enc := AppendAnswer(nil, []*Record{&a, &b})
	got, err := DecodeAnswer(enc, 2)
	if err != nil || len(got) != 2 || !got[0].Verify(public(t, got[0].Node), chain, nil) || !got[1].Verify(public(t, got[1].Node), chain, nil) {
		t.Fatalf("answer: %v", err)
	}
	if _, err := DecodeAnswer(enc, 1); !errors.Is(err, ErrWire) {
		t.Fatalf("more records than asked: %v", err)
	}
	if _, err := DecodeAnswer(append(enc, 0), 2); !errors.Is(err, ErrWire) {
		t.Fatalf("trailing bytes: %v", err)
	}
	broken := AppendAnswer(nil, []*Record{&a})
	broken[len(broken)-sig.SignatureSize-2] = 0x5f
	if _, err := DecodeAnswer(broken, 1); !errors.Is(err, ErrWire) {
		t.Fatalf("a malformed record: %v", err)
	}
}

func FuzzDecode(f *testing.F) {
	_, r := recordOf(f, sig.Ed25519)
	f.Add(r.Append(nil))
	k, pk := keyOf(f, sig.Ed25519)
	q := Query{Node: pk, Height: 1, Targets: []op.KeyID{{1}}}
	q.Sign(&k, chain, rand.Reader)
	f.Add(q.Append(nil))
	f.Add(AppendAnswer(nil, []*Record{&r}))
	_, mq := memberQueryOf(f, sig.Ed25519, op.KeyID{1})
	f.Add(mq.Append(nil))
	f.Fuzz(func(t *testing.T, b []byte) {
		if q, err := DecodeMemberQuery(b, 16); err == nil {
			if !bytes.Equal(q.Append(nil), b) {
				t.Fatal("a member query decodes from a non-canonical encoding")
			}
			if len(b) > MaxMemberQuery(len(q.Targets)) {
				t.Fatalf("a member query of %d bytes above its bound", len(b))
			}
		}
		if r, err := DecodeRecord(b); err == nil {
			if !bytes.Equal(r.Append(nil), b) {
				t.Fatal("a record decodes from a non-canonical encoding")
			}
			for _, a := range r.Addrs() {
				if !Valid(a) {
					t.Fatalf("decoded an invalid address %v", a)
				}
			}
		}
		if q, err := DecodeQuery(b, 16); err == nil {
			if !bytes.Equal(q.Append(nil), b) {
				t.Fatal("a query decodes from a non-canonical encoding")
			}
			for i := 1; i < len(q.Targets); i++ {
				if bytes.Compare(q.Targets[i-1][:], q.Targets[i][:]) >= 0 {
					t.Fatal("decoded unordered targets")
				}
			}
		}
		if rs, err := DecodeAnswer(b, 16); err == nil {
			ptrs := make([]*Record, len(rs))
			for i := range rs {
				ptrs[i] = &rs[i]
			}
			if !bytes.Equal(AppendAnswer(nil, ptrs), b) {
				t.Fatal("an answer decodes from a non-canonical encoding")
			}
		}
	})
}

func BenchmarkVerify(b *testing.B) {
	_, r := recordOf(b, sig.Ed25519)
	k := public(b, r.Node)
	buf := make([]byte, 0, 512)
	b.ReportAllocs()
	for b.Loop() {
		if !r.Verify(k, chain, buf) {
			b.Fatal("verify")
		}
	}
}

func BenchmarkVerifyP256(b *testing.B) {
	_, r := recordOf(b, sig.P256)
	k := public(b, r.Node)
	buf := make([]byte, 0, 512)
	b.ReportAllocs()
	for b.Loop() {
		if !r.Verify(k, chain, buf) {
			b.Fatal("verify")
		}
	}
}

func targets(n int) []op.KeyID {
	out := make([]op.KeyID, n)
	for i := range out {
		out[i] = op.KeyID{0x10, byte(i >> 8), byte(i)}
	}
	return out
}

func query256(b *testing.B) Query {
	k, pk := keyOf(b, sig.Ed25519)
	q := Query{Node: pk, Height: 42, HeaderHash: [32]byte{1}, Targets: targets(256)}
	if err := q.Sign(&k, chain, rand.Reader); err != nil {
		b.Fatal(err)
	}
	return q
}

func BenchmarkDecodeQuery256(b *testing.B) {
	q := query256(b)
	enc := q.Append(nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeQuery(enc, 256); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyQuery256(b *testing.B) {
	q := query256(b)
	k := public(b, q.Node)
	buf := make([]byte, 0, 16<<10)
	b.ReportAllocs()
	for b.Loop() {
		if !q.Verify(k, chain, buf) {
			b.Fatal("verify")
		}
	}
}

func BenchmarkDecodeAnswer256(b *testing.B) {
	rs := make([]*Record, 256)
	for i := range rs {
		_, r := recordOf(b, sig.Ed25519)
		rs[i] = &r
	}
	enc := AppendAnswer(nil, rs)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeAnswer(enc, 256); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeRecord(b *testing.B) {
	_, r := recordOf(b, sig.Ed25519)
	enc := r.Append(nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeRecord(enc); err != nil {
			b.Fatal(err)
		}
	}
}
