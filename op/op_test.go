package op

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/sig"
)

var testLimits = Limits{MaxList: 64, MaxPathDepth: 8}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func mustPath(t testing.TB, labels ...string) Path {
	t.Helper()
	return must(NewPath(labels...))
}

func rawList[T appender](items ...T) List {
	raw := codec.AppendArray(nil, uint64(len(items)))
	for _, it := range items {
		raw = it.Append(raw)
	}
	return List{raw: raw, n: len(items)}
}

func edKey(seed byte) (PubKey, ed25519.PrivateKey) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	return PubKey{Alg: sig.Ed25519, Bytes: priv.Public().(ed25519.PublicKey)}, priv
}

func testKeyID(seed byte) KeyID {
	k, _ := edKey(seed)
	return k.ID()
}

func ref(seed byte, counter uint64, index uint32) FactRef {
	return FactRef{Author: testKeyID(seed), Counter: counter, Index: index}
}

const (
	opGrant = iota
	opExtend
	opRevokeEra
	opRevokeSubject
	opEnrollDirect
	opEnrollPersonal
	opAssertTag
	opAssertAllow
	opAssertRoute
	opRetract
	opRetire
	opAdopt
	opAnchorSet
	opRootKeys
	opPool
	opAssertRouteDNS
	opUpgrade
	opAnchorSetEndpoint
)

func sampleOps(t testing.TB) []Op {
	t.Helper()
	subject, _ := edKey(2)
	node, _ := edKey(3)
	newKey, _ := edKey(4)
	area := must(NewArea(AreaItem{Path: mustPath(t, "p", "infra"), Subtree: true}, AreaItem{Path: mustPath(t, "office")}))
	caps := must(NewCaps(Cap{Action: ActEnroll, Area: area}, Cap{Action: ActRule, Area: area}))
	tags := must(NewPaths(mustPath(t, "p", "infra", "db"), mustPath(t, "office")))
	era := EraRef{Author: testKeyID(1), Counter: 7}
	base := func(k Kind, author KeyID, hasEra bool) Op {
		o := Op{ChainID: []byte("writ-test-1"), Author: author, HasEra: hasEra, Era: era, Counter: 9, NotAfter: 1_800_000_000, Kind: k}
		if !hasEra {
			o.Era = EraRef{}
		}
		if k.IsRevoke() {
			o.Counter = 0
		}
		return o
	}
	ops := make([]Op, 0, opAssertRouteDNS+1)
	add := func(o Op, fill func(*Body)) {
		fill(&o.Body)
		ops = append(ops, o)
	}
	add(base(KindGrant, KeyID{}, false), func(b *Body) {
		b.Grant = Grant{Subject: subject, Label: []byte("vlad"), Caps: caps, NodeLimit: 10, DeviceLimit: 3, FactLimit: 100, Term: 1_900_000_000}
	})
	add(base(KindExtend, testKeyID(1), true), func(b *Body) { b.Extend = Extend{Era: era, Term: 1_950_000_000} })
	add(base(KindRevokeEra, testKeyID(5), false), func(b *Body) { b.RevokeEra = RevokeEra{Era: era} })
	add(base(KindRevokeSubject, KeyID{}, false), func(b *Body) { b.RevokeSubject = RevokeSubject{Subject: testKeyID(2)} })
	add(base(KindEnroll, testKeyID(2), true), func(b *Body) {
		b.Enroll = Enroll{Node: node, Owner: Owner{Area: mustPath(t, "p", "infra")}, Name: []byte("db-1"),
			HasIPv4: true, IPv4: [4]byte{100, 64, 0, 7}, Tags: tags, HasReplace: true, Replace: Replace{Node: ref(2, 3, 0), Transfer: true}}
	})
	add(base(KindEnroll, testKeyID(2), true), func(b *Body) {
		b.Enroll = Enroll{Node: node, Owner: Owner{Personal: true, Subject: testKeyID(2)}, Name: []byte("phone"), Tags: must(NewPaths())}
	})
	add(base(KindAssert, testKeyID(2), true), func(b *Body) {
		b.Assert = Assert{Fact: Fact{Kind: FactTag, Node: ref(2, 3, 0), Tag: mustPath(t, "office")}}
	})
	add(base(KindAssert, testKeyID(2), true), func(b *Body) {
		b.Assert = Assert{Fact: Fact{Kind: FactAllow,
			Source:      Tag{Kind: UserTag, Subject: testKeyID(6)},
			Destination: Tag{Kind: PathTag, Path: mustPath(t, "p", "gw")},
			Ports:       must(NewPortRanges(PortRange{Proto: ProtoTCP, Low: 443, High: 443}, PortRange{Proto: 1})),
			Prefixes:    must(NewPrefixes(Prefix{Addr: [16]byte{10, 1}, Size: 4, Bits: 16}))}}
	})
	add(base(KindAssert, testKeyID(2), true), func(b *Body) {
		b.Assert = Assert{Fact: Fact{Kind: FactRoute, Node: ref(2, 3, 0),
			Prefixes: must(NewPrefixes(Prefix{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8}, Size: 16, Bits: 32}))}}
	})
	add(base(KindRetract, testKeyID(2), true), func(b *Body) {
		b.Retract = Retract{Facts: must(NewFactRefs(ref(2, 3, 1), ref(2, 4, 0)))}
	})
	add(base(KindRetire, testKeyID(3), false), func(b *Body) { b.Retire = Retire{Node: ref(2, 3, 0)} })
	add(base(KindAdopt, testKeyID(1), true), func(b *Body) {
		b.Adopt = Adopt{Eras: must(NewEraRefs(era)), Facts: must(NewFactRefs(ref(2, 3, 0)))}
	})
	add(base(KindAnchorSet, KeyID{}, false), func(b *Body) {
		b.AnchorSet = AnchorSet{Remove: must(NewValidators(ValidatorKey{1})),
			Add: must(NewAnchors(Anchor{Validator: ValidatorKey{2}, Freshness: newKey}))}
	})
	add(base(KindRootKeys, KeyID{}, false), func(b *Body) {
		b.RootKeys = RootKeys{Keys: must(NewPubKeys(subject, newKey)), Threshold: 2}
	})
	add(base(KindPool, testKeyID(2), true), func(b *Body) {
		b.Pool = Pool{Key: newKey, Tags: tags, Owner: mustPath(t, "p", "ci"), MemberLimit: 50}
	})
	add(base(KindAssert, testKeyID(2), true), func(b *Body) {
		b.Assert = Assert{Fact: Fact{Kind: FactRoute, Node: ref(2, 3, 0),
			Prefixes: must(NewPrefixes(Prefix{Addr: [16]byte{10}, Size: 4, Bits: 8}, Prefix{Addr: [16]byte{0xfd, 0x10}, Size: 16, Bits: 16})),
			DNS:      must(NewAddresses(Address{Addr: [16]byte{10, 15, 12, 100}, Size: 4}, Address{Addr: [16]byte{0xfd, 0x10, 15: 0x53}, Size: 16}))}}
	})
	add(base(KindUpgrade, KeyID{}, false), func(b *Body) {
		b.Upgrade = Upgrade{Version: 1, At: 1_800_000_000}
	})
	add(base(KindAnchorSet, KeyID{}, false), func(b *Body) {
		b.AnchorSet = AnchorSet{Remove: must(NewValidators()), Add: must(NewAnchors(Anchor{Validator: ValidatorKey{3}, Freshness: newKey, HasEndpoint: true,
			Endpoint: Endpoint{Addr: Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}, Port: 26662, P2PPort: 26656, NodeID: [20]byte{7, 19: 7}}}))}
	})
	return ops
}

func envelopeFor(o *Op) []byte {
	sigs := make([]*sig.Signature, o.Roles())
	for i := range sigs {
		sigs[i] = &sig.Signature{byte(i + 1)}
	}
	var root []RootSig
	if o.Author.IsRoot() {
		root = []RootSig{{Index: 0, Sig: &sig.Signature{0xaa}}, {Index: 2, Sig: &sig.Signature{0xbb}}}
	}
	return AppendEnvelope(nil, o, root, sigs)
}

func TestRoundTripAllKinds(t *testing.T) {
	seen := map[Kind]bool{}
	for _, o := range sampleOps(t) {
		enc := envelopeFor(&o)
		var e Envelope
		if err := e.Decode(enc, &testLimits); err != nil {
			t.Fatalf("kind %d: %v", o.Kind, err)
		}
		if got := AppendEnvelope(nil, &e.Op, e.RootSigs(), e.Sigs()); !bytes.Equal(got, enc) {
			t.Fatalf("kind %d: round trip changed bytes", o.Kind)
		}
		if !bytes.Equal(e.AppendSigned(nil), AppendSigned(nil, &o)) {
			t.Fatalf("kind %d: signed bytes differ", o.Kind)
		}
		seen[o.Kind] = true
	}
	for k := KindGrant; k <= KindUpgrade+1; k++ {
		if k.Valid() != seen[k] {
			t.Errorf("kind %d not covered", k)
		}
	}
}

func TestDecodeResetsPreviousOperation(t *testing.T) {
	ops := sampleOps(t)
	var e Envelope
	if err := e.Decode(envelopeFor(&ops[opEnrollDirect]), &testLimits); err != nil {
		t.Fatal(err)
	}
	if err := e.Decode(envelopeFor(&ops[opEnrollPersonal]), &testLimits); err != nil {
		t.Fatal(err)
	}
	if e.Op.Body.Enroll.Tags.Len() != 0 || e.Op.Body.Enroll.Owner.Area.raw != nil || e.Op.Body.Enroll.HasReplace || e.Op.Body.Enroll.HasIPv4 {
		t.Fatal("fields from the previous operation survived a new decode")
	}
	if err := e.Decode(envelopeFor(&ops[opRetire]), &testLimits); err != nil {
		t.Fatal(err)
	}
	if e.Op.Era != (EraRef{}) {
		t.Fatal("the era of the previous operation survived a new decode")
	}
	if err := e.Decode([]byte{0x80}, &testLimits); err == nil || len(e.Sigs()) != 0 || len(e.AppendSigned(nil)) != len(signDomain) {
		t.Fatal("a failed decode must not expose the previous signatures")
	}
}

func TestSignAndVerify(t *testing.T) {
	_, priv := edKey(2)
	o := sampleOps(t)[opPool]
	msg := AppendSigned(nil, &o)
	var s1, s2 sig.Signature
	copy(s1[:], ed25519.Sign(priv, msg))
	_, newPriv := edKey(4)
	copy(s2[:], ed25519.Sign(newPriv, msg))
	enc := AppendEnvelope(nil, &o, nil, []*sig.Signature{&s1, &s2})
	var e Envelope
	if err := e.Decode(enc, &testLimits); err != nil {
		t.Fatal(err)
	}
	pk, _ := edKey(2)
	k := must(sig.ParsePublicKey(pk.Alg, pk.Bytes))
	if !k.Verify(e.AppendSigned(nil), e.Sigs()[0]) {
		t.Fatal("author signature rejected")
	}
	e.Op.NotAfter++
	if k.Verify(AppendSigned(nil, &e.Op), e.Sigs()[0]) {
		t.Fatal("signature accepted for modified op")
	}
}

func mutate(t *testing.T, index int, change func(*Op)) []byte {
	t.Helper()
	o := sampleOps(t)[index]
	change(&o)
	return envelopeFor(&o)
}

func replaceOnce(t *testing.T, b, old, new []byte) []byte {
	t.Helper()
	if bytes.Count(b, old) != 1 {
		t.Fatalf("pattern %x occurs %d times", old, bytes.Count(b, old))
	}
	return bytes.Replace(b, old, new, 1)
}

func TestDecodeRejects(t *testing.T) {
	cases := []struct {
		name string
		enc  func(t *testing.T) []byte
		want error
	}{
		{"era with root author", func(t *testing.T) []byte { return mutate(t, opGrant, func(o *Op) { o.HasEra = true }) }, ErrValue},
		{"zero counter", func(t *testing.T) []byte { return mutate(t, opExtend, func(o *Op) { o.Counter = 0 }) }, ErrValue},
		{"empty chain id", func(t *testing.T) []byte { return mutate(t, opExtend, func(o *Op) { o.ChainID = nil }) }, ErrValue},
		{"chain id of 51 bytes", func(t *testing.T) []byte {
			return mutate(t, opExtend, func(o *Op) { o.ChainID = bytes.Repeat([]byte{'a'}, MaxChainID+1) })
		}, ErrValue},
		{"unknown kind", func(t *testing.T) []byte { return mutate(t, opExtend, func(o *Op) { o.Kind = KindUpgrade + 1 }) }, ErrValue},
		{"kind 5", func(t *testing.T) []byte { return mutate(t, opExtend, func(o *Op) { o.Kind = 5 }) }, ErrValue},
		{"kind 7", func(t *testing.T) []byte { return mutate(t, opExtend, func(o *Op) { o.Kind = 7 }) }, ErrValue},
		{"cap action 4", func(t *testing.T) []byte {
			return mutate(t, opGrant, func(o *Op) {
				a := must(NewArea(AreaItem{Path: mustPath(t, "a")}))
				o.Body.Grant.Caps = Caps{rawList(Cap{Action: 4, Area: a})}
			})
		}, ErrValue},
		{"route without prefixes", func(t *testing.T) []byte {
			return mutate(t, opAssertRoute, func(o *Op) { o.Body.Assert.Fact.Prefixes = must(NewPrefixes()) })
		}, ErrEmpty},
		{"route with five dns servers", func(t *testing.T) []byte {
			return mutate(t, opAssertRouteDNS, func(o *Op) {
				var a []Address
				for i := range MaxDNS + 1 {
					a = append(a, Address{Addr: [16]byte{10, 0, 0, byte(i + 1)}, Size: 4})
				}
				o.Body.Assert.Fact.DNS = Addresses{rawList(a...)}
			})
		}, ErrTooLong},
		{"route with unsorted dns servers", func(t *testing.T) []byte {
			return mutate(t, opAssertRouteDNS, func(o *Op) {
				o.Body.Assert.Fact.DNS = Addresses{rawList(Address{Addr: [16]byte{10, 0, 0, 2}, Size: 4}, Address{Addr: [16]byte{10, 0, 0, 1}, Size: 4})}
			})
		}, ErrUnordered},
		{"route with a five-byte dns server", func(t *testing.T) []byte {
			return mutate(t, opAssertRouteDNS, func(o *Op) {
				o.Body.Assert.Fact.DNS = Addresses{List{raw: codec.AppendBytes(codec.AppendArray(nil, 1), []byte{10, 0, 0, 1, 2}), n: 1}}
			})
		}, ErrValue},
		{"route with an ipv4-mapped dns server", func(t *testing.T) []byte {
			return mutate(t, opAssertRouteDNS, func(o *Op) {
				o.Body.Assert.Fact.DNS = Addresses{List{raw: codec.AppendBytes(codec.AppendArray(nil, 1), append(make([]byte, 10), 0xff, 0xff, 10, 0, 0, 1)), n: 1}}
			})
		}, ErrValue},
		{"allow without ports", func(t *testing.T) []byte {
			return mutate(t, opAssertAllow, func(o *Op) { o.Body.Assert.Fact.Ports = must(NewPortRanges()) })
		}, ErrEmpty},
		{"empty adopt", func(t *testing.T) []byte {
			return mutate(t, opAdopt, func(o *Op) { o.Body.Adopt = Adopt{Eras: must(NewEraRefs()), Facts: must(NewFactRefs())} })
		}, ErrEmpty},
		{"two caps for one action", func(t *testing.T) []byte {
			return mutate(t, opGrant, func(o *Op) {
				a := must(NewArea(AreaItem{Path: mustPath(t, "a")}))
				b := must(NewArea(AreaItem{Path: mustPath(t, "b")}))
				o.Body.Grant.Caps = Caps{rawList(Cap{Action: ActRule, Area: a}, Cap{Action: ActRule, Area: b})}
			})
		}, ErrUnordered},
		{"pool without members", func(t *testing.T) []byte {
			return mutate(t, opPool, func(o *Op) { o.Body.Pool.MemberLimit = 0 })
		}, ErrValue},
		{"pool with unsorted tags", func(t *testing.T) []byte {
			return mutate(t, opPool, func(o *Op) {
				a, b := mustPath(t, "a"), mustPath(t, "b")
				o.Body.Pool.Tags = Paths{rawList(b, a)}
			})
		}, ErrUnordered},
		{"threshold over keys", func(t *testing.T) []byte {
			return mutate(t, opRootKeys, func(o *Op) { o.Body.RootKeys.Threshold = 3 })
		}, ErrValue},
		{"33 root keys", func(t *testing.T) []byte {
			return mutate(t, opRootKeys, func(o *Op) {
				keys := make([]PubKey, MaxSignatures+1)
				for i := range keys {
					keys[i], _ = edKey(byte(i + 10))
				}
				o.Body.RootKeys = RootKeys{Keys: PubKeys{rawList(keys...)}, Threshold: 1}
			})
		}, ErrValue},
		{"fact kind 256", func(t *testing.T) []byte {
			enc := mutate(t, opAssertTag, func(*Op) {})
			return replaceOnce(t, enc, []byte{0x81, 0x83, 0x00}, []byte{0x81, 0x83, 0x19, 0x01, 0x00})
		}, ErrValue},
		{"tag kind 257", func(t *testing.T) []byte {
			enc := mutate(t, opAssertAllow, func(*Op) {})
			return replaceOnce(t, enc, []byte{0x82, 0x01, 0x58, 0x20}, []byte{0x82, 0x19, 0x01, 0x01, 0x58, 0x20})
		}, ErrValue},
	}
	for _, c := range cases {
		var e Envelope
		if err := e.Decode(c.enc(t), &testLimits); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestRootSignatureIndexBound(t *testing.T) {
	o := sampleOps(t)[opRevokeSubject]
	enc := AppendEnvelope(nil, &o, []RootSig{{Index: MaxSignatures, Sig: &sig.Signature{}}}, nil)
	var e Envelope
	if err := e.Decode(enc, &testLimits); !errors.Is(err, ErrValue) {
		t.Fatalf("root signature index %d: %v", MaxSignatures, err)
	}
}

func TestRootSignatureOrder(t *testing.T) {
	o := sampleOps(t)[opRevokeSubject]
	for _, c := range []struct {
		name    string
		indices []uint8
		want    error
	}{
		{"ascending", []uint8{0, 1}, nil},
		{"the same index twice", []uint8{0, 0}, ErrUnordered},
		{"descending", []uint8{2, 1}, ErrUnordered},
	} {
		root := make([]RootSig, len(c.indices))
		for i, idx := range c.indices {
			root[i] = RootSig{Index: idx, Sig: &sig.Signature{byte(i + 1)}}
		}
		var e Envelope
		if err := e.Decode(AppendEnvelope(nil, &o, root, nil), &testLimits); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestSignatureCountMustMatchRoles(t *testing.T) {
	o := sampleOps(t)[opExtend]
	for _, n := range []int{0, 2} {
		sigs := make([]*sig.Signature, n)
		for i := range sigs {
			sigs[i] = &sig.Signature{}
		}
		var e Envelope
		if err := e.Decode(AppendEnvelope(nil, &o, nil, sigs), &testLimits); !errors.Is(err, ErrValue) {
			t.Errorf("%d signatures: %v", n, err)
		}
	}
}

func TestValuesReject(t *testing.T) {
	cases := []struct {
		name   string
		enc    []byte
		decode func(*codec.Decoder) error
		want   error
	}{
		{"user as first label", pathBytes("user", "x"), decodeAs(elemPath), ErrValue},
		{"empty path", pathBytes(), decodeAs(elemPath), ErrEmpty},
		{"path too deep", pathBytes("a", "b", "c", "d", "e", "f", "g", "h", "i"), decodeAs(elemPath), ErrTooLong},
		{"ipv4-mapped prefix", prefixBytes(append(make([]byte, 10), 0xff, 0xff, 10, 0, 0, 0), 104), decodeAs(elemPrefix), ErrValue},
		{"ipv4-mapped space", prefixBytes(append(make([]byte, 10), 0xff, 0xff, 0, 0, 0, 0), 96), decodeAs(elemPrefix), ErrValue},
		{"host bits set", prefixBytes([]byte{10, 0, 0, 1}, 24), decodeAs(elemPrefix), ErrValue},
		{"host bits in default route", prefixBytes([]byte{0, 0, 0, 1}, 0), decodeAs(elemPrefix), ErrValue},
		{"prefix too long", prefixBytes([]byte{10, 0, 0, 0}, 33), decodeAs(elemPrefix), ErrValue},
		{"tcp port zero", PortRange{Proto: ProtoTCP}.Append(nil), decodeAs(elemPortRange), ErrValue},
		{"tcp low over high", PortRange{Proto: ProtoTCP, Low: 9, High: 8}.Append(nil), decodeAs(elemPortRange), ErrValue},
		{"icmp with port", PortRange{Proto: 1, Low: 1, High: 1}.Append(nil), decodeAs(elemPortRange), ErrValue},
		{"root key id", KeyID{}.Append(nil), keyIDDecode, ErrKey},
		{"short ed25519 key", PubKey{Alg: sig.Ed25519, Bytes: make([]byte, 31)}.Append(nil), decodeAs(elemPubKey), ErrKey},
		{"unknown alg", PubKey{Alg: 9, Bytes: make([]byte, 32)}.Append(nil), decodeAs(elemPubKey), ErrKey},
		{"bad tag kind", append(codec.AppendUint(codec.AppendArray(nil, 2), 2), 0x80), tagDecode, ErrValue},
		{"owner kind 2", append(codec.AppendUint(codec.AppendArray(nil, 2), 2), 0x80), ownerDecode, ErrValue},
	}
	for _, c := range cases {
		d := codec.NewDecoder(c.enc)
		if err := c.decode(&d); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestDefaultRouteAccepted(t *testing.T) {
	d := codec.NewDecoder(prefixBytes([]byte{0, 0, 0, 0}, 0))
	if err := decodeElem(&d, &testLimits, elemPrefix); err != nil {
		t.Fatal(err)
	}
}

func TestConstructorsValidate(t *testing.T) {
	if _, err := NewPaths(Path{}); err == nil {
		t.Error("zero path accepted")
	}
	if _, err := NewValidators(ValidatorKey{1}, ValidatorKey{1}); !errors.Is(err, ErrUnordered) {
		t.Errorf("duplicate validators: %v", err)
	}
	if _, err := NewArea(); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty area: %v", err)
	}
	if _, err := NewPubKey(sig.Ed25519, make([]byte, 33)); !errors.Is(err, ErrKey) {
		t.Errorf("long ed25519 key: %v", err)
	}
}

func decodeAs(e elem) func(*codec.Decoder) error {
	return func(d *codec.Decoder) error { return decodeElem(d, &testLimits, e) }
}

func keyIDDecode(d *codec.Decoder) error {
	var k KeyID
	return k.decode(d, &testLimits)
}

func tagDecode(d *codec.Decoder) error {
	var t Tag
	return t.decode(d, &testLimits)
}

func ownerDecode(d *codec.Decoder) error {
	var o Owner
	return o.decode(d, &testLimits)
}

func pathBytes(labels ...string) []byte {
	dst := codec.AppendArray(nil, uint64(len(labels)))
	for _, l := range labels {
		dst = codec.AppendLabel(dst, []byte(l))
	}
	return dst
}

func prefixBytes(addr []byte, bits uint64) []byte {
	return codec.AppendUint(codec.AppendBytes(codec.AppendArray(nil, 2), addr), bits)
}

func TestKeyIDDomainSeparated(t *testing.T) {
	k, _ := edKey(1)
	var wg [WireGuardKeySize]byte
	copy(wg[:], k.Bytes)
	if k.ID() == WireGuardID(&wg) {
		t.Fatal("same bytes under different algorithms must give different ids")
	}
}

func TestDecodeZeroAlloc(t *testing.T) {
	var e Envelope
	for _, o := range sampleOps(t) {
		enc := envelopeFor(&o)
		if n := testing.AllocsPerRun(50, func() { _ = e.Decode(enc, &testLimits) }); n != 0 {
			t.Errorf("kind %d: decode allocs = %v", o.Kind, n)
		}
	}
}

func benchmarkDecode(b *testing.B, index int) {
	o := sampleOps(b)[index]
	enc := envelopeFor(&o)
	var e Envelope
	b.ReportAllocs()
	for b.Loop() {
		if err := e.Decode(enc, &testLimits); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecodeEnroll(b *testing.B) { benchmarkDecode(b, opEnrollDirect) }
func BenchmarkDecodeGrant(b *testing.B)  { benchmarkDecode(b, opGrant) }

func BenchmarkSignedID(b *testing.B) {
	o := sampleOps(b)[opEnrollDirect]
	enc := envelopeFor(&o)
	var e Envelope
	if err := e.Decode(enc, &testLimits); err != nil {
		b.Fatal(err)
	}
	scratch := make([]byte, 0, 1024)
	b.ReportAllocs()
	for b.Loop() {
		_, scratch = e.ID(scratch)
	}
}

func BenchmarkAppendEnvelope(b *testing.B) {
	o := sampleOps(b)[opEnrollDirect]
	sigs := []*sig.Signature{{1}, {2}, {3}}
	buf := make([]byte, 0, 1024)
	b.ReportAllocs()
	for b.Loop() {
		buf = AppendEnvelope(buf[:0], &o, nil, sigs)
	}
}

func FuzzEnvelope(f *testing.F) {
	for _, o := range sampleOps(f) {
		f.Add(envelopeFor(&o))
	}
	o := sampleOps(f)[opAssertTag]
	f.Add(bytes.Replace(envelopeFor(&o), []byte{0x81, 0x83, 0x00}, []byte{0x81, 0x83, 0x19, 0x01, 0x00}, 1))
	f.Fuzz(func(t *testing.T, in []byte) {
		var e Envelope
		if e.Decode(in, &testLimits) != nil {
			return
		}
		if got := AppendEnvelope(nil, &e.Op, e.RootSigs(), e.Sigs()); !bytes.Equal(got, in) {
			t.Fatalf("accepted input that does not re-encode to itself:\n in %x\nout %x", in, got)
		}
		if revoke, err := PeekRevoke(in); err != nil || revoke != e.Op.Kind.IsRevoke() {
			t.Fatalf("peek says revoke %v (%v), the operation is kind %d", revoke, err, e.Op.Kind)
		}
	})
}

func TestPeekRevoke(t *testing.T) {
	for i, o := range sampleOps(t) {
		if revoke, err := PeekRevoke(envelopeFor(&o)); err != nil || revoke != o.Kind.IsRevoke() {
			t.Fatalf("sample %d kind %d: peek %v %v", i, o.Kind, revoke, err)
		}
	}
	for _, b := range [][]byte{nil, {0x83}, {0x83, 0x87, 0x40}} {
		if _, err := PeekRevoke(b); err == nil {
			t.Fatalf("%x: peeked", b)
		}
	}
}

func TestGrantWithoutLabelRoundTrip(t *testing.T) {
	o := sampleOps(t)[opGrant]
	o.Body.Grant.Label = nil
	enc := envelopeFor(&o)
	var e Envelope
	if err := e.Decode(enc, &testLimits); err != nil {
		t.Fatal(err)
	}
	if e.Op.Body.Grant.Label != nil || !bytes.Equal(AppendEnvelope(nil, &e.Op, e.RootSigs(), e.Sigs()), enc) {
		t.Fatal("grant without label did not round trip")
	}
}

func TestAreaCoverage(t *testing.T) {
	infra := mustPath(t, "p", "infra")
	db := mustPath(t, "p", "infra", "db")
	other := mustPath(t, "p", "infrastructure")
	sub := AreaItem{Path: infra, Subtree: true}
	exact := AreaItem{Path: infra}
	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"subtree covers itself", sub.Covers(infra), true},
		{"subtree covers child", sub.Covers(db), true},
		{"subtree is by components, not bytes", sub.Covers(other), false},
		{"exact covers itself", exact.Covers(infra), true},
		{"exact does not cover child", exact.Covers(db), false},
		{"subtree contains exact", sub.Contains(exact), true},
		{"exact does not contain subtree", exact.Contains(sub), false},
		{"subtree contains child subtree", sub.Contains(AreaItem{Path: db, Subtree: true}), true},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s: got %v", c.name, c.got)
		}
	}
	wide := must(NewCaps(Cap{Action: ActEnroll, Area: must(NewArea(sub))}, Cap{Action: ActRule, Area: must(NewArea(sub))}))
	narrow := must(NewCaps(Cap{Action: ActEnroll, Area: must(NewArea(AreaItem{Path: db}))}))
	foreign := must(NewCaps(Cap{Action: ActRoute, Area: must(NewArea(AreaItem{Path: db}))}))
	if !wide.Contains(narrow) || narrow.Contains(wide) || wide.Contains(foreign) {
		t.Fatal("caps containment wrong")
	}
}

func TestRouteOwnHasNoArea(t *testing.T) {
	area := must(NewArea(AreaItem{Path: mustPath(t, "a")}))
	cases := []struct {
		name string
		cap  Cap
		ok   bool
	}{
		{"route-own without area", Cap{Action: ActRouteOwn}, true},
		{"route-own with area", Cap{Action: ActRouteOwn, Area: area}, false},
		{"route without area", Cap{Action: ActRoute}, false},
		{"pool with area", Cap{Action: ActPool, Area: area}, true},
		{"pool without area", Cap{Action: ActPool}, false},
		{"action past pool", Cap{Action: ActPool + 1, Area: area}, false},
	}
	for _, c := range cases {
		d := codec.NewDecoder(c.cap.Append(nil))
		var got Cap
		if err := got.decode(&d, &testLimits); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestCountersAreUint32(t *testing.T) {
	big := uint64(1) << 32
	cases := []struct {
		name   string
		enc    []byte
		decode func(*codec.Decoder) error
	}{
		{"era ref", EraRef{Author: testKeyID(1), Counter: big + 1}.Append(nil),
			func(d *codec.Decoder) error { var e EraRef; return e.decode(d, &testLimits) }},
		{"fact ref", FactRef{Author: testKeyID(1), Counter: big + 1}.Append(nil),
			func(d *codec.Decoder) error { var r FactRef; return r.decode(d, &testLimits) }},
	}
	for _, c := range cases {
		d := codec.NewDecoder(c.enc)
		if err := c.decode(&d); !errors.Is(err, codec.ErrRange) {
			t.Errorf("%s with counter 2^32+1: %v", c.name, err)
		}
	}
	o := sampleOps(t)[opExtend]
	o.Counter = big + 1
	var e Envelope
	if err := e.Decode(envelopeFor(&o), &testLimits); !errors.Is(err, codec.ErrRange) {
		t.Fatalf("op counter 2^32+1: %v", err)
	}
}

func TestRouteWithoutDNSKeepsItsBytes(t *testing.T) {
	o := sampleOps(t)[opAssertRoute]
	f := &o.Body.Assert.Fact
	want := codec.AppendUint(codec.AppendArray(nil, 3), uint64(FactRoute))
	want = f.Prefixes.Append(f.Node.Append(want))
	if got := f.Append(nil); !bytes.Equal(got, want) {
		t.Fatalf("a Route without DNS servers is %x, want %x", got, want)
	}
	enc := envelopeFor(&o)
	empty := replaceOnce(t, enc, want, append(append(codec.AppendArray(nil, 4), want[1:]...), 0x80))
	var e Envelope
	if err := e.Decode(empty, &testLimits); !errors.Is(err, ErrEmpty) {
		t.Fatalf("a Route with an empty DNS list: %v", err)
	}
	four := replaceOnce(t, enc, want, append(append(codec.AppendArray(nil, 4), want[1:]...), codec.AppendBytes(codec.AppendArray(nil, 1), []byte{10, 0, 0, 53})...))
	if err := e.Decode(four, &testLimits); err != nil || e.Op.Body.Assert.Fact.DNS.Len() != 1 {
		t.Fatalf("a Route with one DNS server: %v", err)
	}
}

func TestAddressIn(t *testing.T) {
	p := Prefix{Addr: [16]byte{10, 0x80}, Size: 4, Bits: 9}
	cases := []struct {
		a    Address
		want bool
	}{
		{Address{Addr: [16]byte{10, 0x80, 0, 1}, Size: 4}, true},
		{Address{Addr: [16]byte{10, 0xff, 255, 255}, Size: 4}, true},
		{Address{Addr: [16]byte{10, 0x7f, 255, 255}, Size: 4}, false},
		{Address{Addr: [16]byte{11, 0x80}, Size: 4}, false},
		{Address{Addr: [16]byte{10, 0x80}, Size: 16}, false},
	}
	for _, c := range cases {
		if got := c.a.In(&p); got != c.want {
			t.Errorf("%v in %v: %v", c.a, p, got)
		}
	}
	all := Prefix{Size: 16}
	if !(&Address{Addr: [16]byte{0xfd, 15: 1}, Size: 16}).In(&all) {
		t.Error("an IPv6 address outside ::/0")
	}
}

func TestAddressDecodeLeavesNothingOfTheValueBefore(t *testing.T) {
	for _, c := range []struct {
		name string
		in   []byte
		want Address
	}{
		{"IPv4 over an IPv6 address", []byte{203, 0, 113, 7}, Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}},
		{"IPv6 over an IPv6 address", []byte{0x20, 0x01, 0x0d, 0xb8, 15: 9}, Address{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 9}, Size: 16}},
	} {
		a := Address{Addr: [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, Size: 16}
		d := codec.NewDecoder(codec.AppendBytes(nil, c.in))
		if err := a.decode(&d, nil); err != nil || a != c.want {
			t.Errorf("%s: %v %+v", c.name, err, a)
		}
	}
}

func TestUpgradeBody(t *testing.T) {
	enc := func(items ...uint64) []byte {
		b := codec.AppendArray(nil, uint64(len(items)))
		for _, v := range items {
			b = codec.AppendUint(b, v)
		}
		return b
	}
	for _, c := range []struct {
		name string
		in   []byte
		ok   bool
	}{
		{"version and time", enc(1, 1_800_000_000), true},
		{"version zero", enc(0, 1_800_000_000), false},
		{"time zero", enc(1, 0), false},
		{"one item", enc(1), false},
		{"three items", enc(1, 2, 3), false},
	} {
		var u Upgrade
		d := codec.NewDecoder(c.in)
		err := u.decode(&d)
		if (err == nil) != c.ok {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.ok && !bytes.Equal(u.Append(nil), c.in) {
			t.Fatalf("%s: round trip changed bytes", c.name)
		}
	}
}

func TestAnchorEndpoint(t *testing.T) {
	key, _ := edKey(9)
	enc := func(items ...func([]byte) []byte) []byte {
		b := codec.AppendArray(nil, uint64(len(items)))
		for _, f := range items {
			b = f(b)
		}
		return b
	}
	validator := func(b []byte) []byte { return codec.AppendBytes(b, make([]byte, 32)) }
	fresh := func(b []byte) []byte { return key.Append(b) }
	node := make([]byte, 20)
	node[0] = 0xab
	endpoint := func(addr []byte, port, p2p uint64, id []byte) func([]byte) []byte {
		return func(b []byte) []byte {
			b = codec.AppendUint(codec.AppendUint(codec.AppendBytes(codec.AppendArray(b, 4), addr), port), p2p)
			return codec.AppendBytes(b, id)
		}
	}
	short := func(addr []byte, port uint64) func([]byte) []byte {
		return func(b []byte) []byte {
			return codec.AppendUint(codec.AppendBytes(codec.AppendArray(b, 2), addr), port)
		}
	}
	five := func(b []byte) []byte {
		b = codec.AppendUint(codec.AppendUint(codec.AppendBytes(codec.AppendArray(b, 5), v4()), 26662), 26656)
		return codec.AppendUint(codec.AppendBytes(b, node), 1)
	}
	for _, c := range []struct {
		name string
		in   []byte
		ok   bool
	}{
		{"without an address", enc(validator, fresh), true},
		{"with an IPv4 address", enc(validator, fresh, endpoint(v4(), 26662, 26656, node)), true},
		{"with an IPv6 address", enc(validator, fresh, endpoint(append([]byte{0x20, 1, 0xd, 0xb8}, make([]byte, 12)...), 443, 26656, node)), true},
		{"with the highest ports", enc(validator, fresh, endpoint(v4(), 65535, 1, node)), true},
		{"port 0", enc(validator, fresh, endpoint(v4(), 0, 26656, node)), false},
		{"port 65536", enc(validator, fresh, endpoint(v4(), 65536, 26656, node)), false},
		{"p2p port 0", enc(validator, fresh, endpoint(v4(), 26662, 0, node)), false},
		{"p2p port 65536", enc(validator, fresh, endpoint(v4(), 26662, 65536, node)), false},
		{"p2p port equal to the service port", enc(validator, fresh, endpoint(v4(), 26662, 26662, node)), false},
		{"a 19-byte node ID", enc(validator, fresh, endpoint(v4(), 26662, 26656, node[:19])), false},
		{"a 21-byte node ID", enc(validator, fresh, endpoint(v4(), 26662, 26656, append(node[:20:20], 1))), false},
		{"an empty node ID", enc(validator, fresh, endpoint(v4(), 26662, 26656, nil)), false},
		{"a zero node ID", enc(validator, fresh, endpoint(v4(), 26662, 26656, make([]byte, 20))), false},
		{"a node ID with only its last byte set", enc(validator, fresh, endpoint(v4(), 26662, 26656, append(make([]byte, 19), 1))), true},
		{"five endpoint items", enc(validator, fresh, five), false},
		{"only an address and a port", enc(validator, fresh, short(v4(), 26662)), false},
		{"a 5-byte address", enc(validator, fresh, endpoint(append(v4(), 1), 443, 26656, node)), false},
		{"an IPv4-mapped address", enc(validator, fresh, endpoint(append(append(make([]byte, 10), 0xff, 0xff), v4()...), 443, 26656, node)), false},
		{"four items", enc(validator, fresh, endpoint(v4(), 443, 26656, node), endpoint(v4(), 443, 26656, node)), false},
		{"one item", enc(validator), false},
	} {
		var a Anchor
		d := codec.NewDecoder(c.in)
		err := a.decode(&d, &testLimits)
		if (err == nil) != c.ok {
			t.Fatalf("%s: %v", c.name, err)
		}
		if c.ok && !bytes.Equal(a.Append(nil), c.in) {
			t.Fatalf("%s: round trip changed bytes", c.name)
		}
	}
}

func v4() []byte { return []byte{203, 0, 113, 7} }
