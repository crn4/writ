package endpoint

import (
	"bytes"
	"crypto/rand"
	"errors"
	"math"
	"testing"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func memberQueryOf(t testing.TB, alg sig.Alg, targets ...op.KeyID) (sig.PrivateKey, MemberQuery) {
	pk, pool := keyOf(t, alg)
	mk, member := keyOf(t, alg)
	d := delegation.Delegation{ChainID: chain, Pool: pool, Member: member, WireGuard: [32]byte{5}, NotAfter: 1_800_000_000, TrustHeight: 3,
		TrustHash: [32]byte{4}, Label: []byte("job")}
	if err := d.Sign(&pk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	q := MemberQuery{Delegation: d, Seq: 1_700_000_000_000_000_001, Height: 11, HeaderHash: [32]byte{7}, Targets: targets}
	if err := q.Sign(&mk, chain, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return mk, q
}

func largestMemberQuery(t testing.TB, n int) []byte {
	pk, pool := keyOf(t, sig.P256)
	mk, member := keyOf(t, sig.P256)
	d := delegation.Delegation{ChainID: bytes.Repeat([]byte{'c'}, op.MaxChainID), Pool: pool, Member: member, WireGuard: [32]byte{1},
		NotAfter: math.MaxUint64, TrustHeight: math.MaxUint64, TrustHash: [32]byte{2}, Label: bytes.Repeat([]byte{'~'}, delegation.MaxLabel)}
	if err := d.Sign(&pk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	q := MemberQuery{Delegation: d, Seq: math.MaxUint64, Height: math.MaxUint64}
	for i := range n {
		q.Targets = append(q.Targets, op.KeyID{0xff, byte(i >> 8), byte(i)})
	}
	if err := q.Sign(&mk, chain, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return q.Append(nil)
}

func TestMemberQueryRoundTrip(t *testing.T) {
	for _, alg := range []sig.Alg{sig.Ed25519, sig.P256} {
		_, q := memberQueryOf(t, alg, op.KeyID{3}, op.KeyID{1}, op.KeyID{3})
		if len(q.Targets) != 2 || q.Targets[0] != (op.KeyID{1}) {
			t.Fatalf("signing did not order the targets: %v", q.Targets)
		}
		b := q.Append(nil)
		got, err := DecodeMemberQuery(b, 2)
		if err != nil || !bytes.Equal(got.Append(nil), b) || got.Delegation.Verify() != nil {
			t.Fatalf("round trip: %v", err)
		}
		mk := public(t, got.Delegation.Member)
		if !got.Verify(mk, chain, nil) {
			t.Fatal("the member's signature does not verify")
		}
		if got.Verify(mk, []byte("other"), nil) {
			t.Fatal("verifies on another chain")
		}
		if got.Verify(public(t, got.Delegation.Pool), chain, nil) {
			t.Fatal("verifies with the pool key")
		}
		got.Seq++
		if got.Verify(mk, chain, nil) {
			t.Fatal("a changed sequence number verifies")
		}
		got.Seq--
		got.Targets[1][0] ^= 0x80
		if got.Verify(mk, chain, nil) {
			t.Fatal("a changed target verifies")
		}
		if _, err := DecodeMemberQuery(b, 1); !errors.Is(err, ErrWire) {
			t.Fatalf("more targets than allowed: %v", err)
		}
	}
	for _, n := range []int{0, 1, 256} {
		if b := largestMemberQuery(t, n); len(b) > MaxMemberQuery(n) {
			t.Fatalf("%d targets: %d bytes above the bound %d", n, len(b), MaxMemberQuery(n))
		}
	}
}

func TestMemberQuerySignRefuses(t *testing.T) {
	_, q := memberQueryOf(t, sig.Ed25519)
	other, _ := keyOf(t, sig.Ed25519)
	if err := q.Sign(&other, chain, rand.Reader); !errors.Is(err, delegation.ErrKey) {
		t.Fatalf("signed with a key that is not the member's: %v", err)
	}
	mk, q := memberQueryOf(t, sig.Ed25519)
	q.Targets = []op.KeyID{{}}
	if err := q.Sign(&mk, chain, rand.Reader); !errors.Is(err, ErrTargets) {
		t.Fatalf("signed a query for the root key: %v", err)
	}
}

func TestDecodeMemberQueryRefuses(t *testing.T) {
	_, q := memberQueryOf(t, sig.Ed25519)
	deleg := q.Delegation.Append(nil)
	body := func(arity, version, height uint64, deleg []byte, targets ...op.KeyID) []byte {
		b := codec.AppendUint(codec.AppendArray(codec.AppendArray(nil, 2), arity), version)
		b = codec.AppendBytes(b, deleg)
		b = codec.AppendUint(b, 9)
		b = codec.AppendUint(b, height)
		b = codec.AppendBytes(b, make([]byte, 32))
		b = appendTargets(b, targets)
		return codec.AppendBytes(b, make([]byte, sig.SignatureSize))
	}
	if _, err := DecodeMemberQuery(body(6, wireVersion, 1, deleg, op.KeyID{1}, op.KeyID{2}), 4); err != nil {
		t.Fatalf("the reference encoding: %v", err)
	}
	broken := bytes.Clone(deleg)
	broken[2] ^= 0xff
	for name, b := range map[string][]byte{
		"arity":       body(4, wireVersion, 1, deleg),
		"version":     body(6, 2, 1, deleg),
		"height":      body(6, wireVersion, 0, deleg),
		"delegation":  body(6, wireVersion, 1, broken),
		"empty":       body(6, wireVersion, 1, nil),
		"trailing":    body(6, wireVersion, 1, append(bytes.Clone(deleg), 0)),
		"root":        body(6, wireVersion, 1, deleg, op.KeyID{}),
		"duplicate":   body(6, wireVersion, 1, deleg, op.KeyID{1}, op.KeyID{1}),
		"unordered":   body(6, wireVersion, 1, deleg, op.KeyID{2}, op.KeyID{1}),
		"too many":    body(6, wireVersion, 1, deleg, op.KeyID{1}, op.KeyID{2}, op.KeyID{3}, op.KeyID{4}, op.KeyID{5}),
		"after":       append(body(6, wireVersion, 1, deleg), 0),
		"truncated":   body(6, wireVersion, 1, deleg)[:40],
		"node query":  q.Append(nil)[:0],
		"other query": func() []byte { _, nq := keyOf(t, sig.Ed25519); return (&Query{Node: nq, Height: 1}).Append(nil) }(),
	} {
		if _, err := DecodeMemberQuery(b, 4); !errors.Is(err, ErrWire) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestQueryDomainsDiffer(t *testing.T) {
	mk, q := memberQueryOf(t, sig.Ed25519)
	nq := Query{Node: q.Delegation.Member, Height: q.Height, HeaderHash: q.HeaderHash}
	if err := nq.Sign(&mk, chain, rand.Reader); err != nil {
		t.Fatal(err)
	}
	q.Sig = nq.Sig
	if q.Verify(public(t, q.Delegation.Member), chain, nil) {
		t.Fatal("a node query's signature passes as a member query's")
	}
}

func BenchmarkVerifyMemberQuery(b *testing.B) {
	_, q := memberQueryOf(b, sig.Ed25519, op.KeyID{1}, op.KeyID{2})
	k := public(b, q.Delegation.Member)
	buf := make([]byte, 0, 1024)
	b.ReportAllocs()
	for b.Loop() {
		if !q.Verify(k, chain, buf) {
			b.Fatal("verify")
		}
	}
}

func BenchmarkDecodeMemberQuery(b *testing.B) {
	_, q := memberQueryOf(b, sig.Ed25519, op.KeyID{1}, op.KeyID{2})
	enc := q.Append(nil)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := DecodeMemberQuery(enc, 4); err != nil {
			b.Fatal(err)
		}
	}
}
