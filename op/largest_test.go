package op_test

import (
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func largestLabel(i, depth int) string {
	s := fmt.Sprintf("l%d-%d-", i, depth)
	return s + strings.Repeat("a", 63-len(s))
}

func largestPath(t *testing.T, i, depth int) op.Path {
	labels := make([]string, depth)
	for d := range labels {
		labels[d] = largestLabel(i, d)
	}
	p, err := op.NewPath(labels...)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func largestPaths(t *testing.T, lim op.Limits) op.Paths {
	items := make([]op.Path, lim.MaxList)
	for i := range items {
		items[i] = largestPath(t, i, lim.MaxPathDepth)
	}
	ps, err := op.NewPaths(items...)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func largestArea(t *testing.T, lim op.Limits, seed int) op.Area {
	items := make([]op.AreaItem, lim.MaxList)
	for i := range items {
		items[i] = op.AreaItem{Path: largestPath(t, seed*lim.MaxList+i, lim.MaxPathDepth), Subtree: true}
	}
	a, err := op.NewArea(items...)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func largestKey(t *testing.T, i int) op.PubKey {
	seed := make([]byte, ed25519.SeedSize)
	binary.BigEndian.PutUint64(seed, uint64(i)+1)
	k, err := op.NewPubKey(sig.Ed25519, ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func largestID(i int) op.KeyID {
	var id op.KeyID
	binary.BigEndian.PutUint64(id[:], uint64(i)+1)
	return id
}

func largestPrefixes(t *testing.T, n int) op.Prefixes {
	items := make([]op.Prefix, n)
	for i := range items {
		items[i] = op.Prefix{Size: 16, Bits: 128}
		items[i].Addr[0] = 0x20
		binary.BigEndian.PutUint64(items[i].Addr[8:], uint64(i)+1)
	}
	ps, err := op.NewPrefixes(items...)
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestLargestOperations(t *testing.T) {
	p := params.Default()
	lim := p.Limits
	var ports []op.PortRange
	for i := range lim.MaxList {
		ports = append(ports, op.PortRange{Proto: op.ProtoTCP, Low: uint16(2*i + 1), High: uint16(2*i + 1)})
	}
	pr, err := op.NewPortRanges(ports...)
	if err != nil {
		t.Fatal(err)
	}
	var dns []op.Address
	for i := range op.MaxDNS {
		a := op.Address{Size: 16}
		a.Addr[0], a.Addr[15] = 0x20, byte(i+1)
		dns = append(dns, a)
	}
	ds, err := op.NewAddresses(dns...)
	if err != nil {
		t.Fatal(err)
	}
	var caps []op.Cap
	for i, act := range []op.Action{op.ActGrant, op.ActEnroll, op.ActEnrollOwn, op.ActRule, op.ActRoute, op.ActPool} {
		caps = append(caps, op.Cap{Action: act, Area: largestArea(t, lim, i)})
	}
	caps = append(caps, op.Cap{Action: op.ActRouteOwn})
	cs, err := op.NewCaps(caps...)
	if err != nil {
		t.Fatal(err)
	}
	var eras []op.EraRef
	var facts []op.FactRef
	for i := range lim.MaxList {
		eras = append(eras, op.EraRef{Author: largestID(i), Counter: 1<<32 - 1})
		facts = append(facts, op.FactRef{Author: largestID(i), Counter: 1<<32 - 1, Index: 1<<32 - 1})
	}
	es, err := op.NewEraRefs(eras...)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := op.NewFactRefs(facts...)
	if err != nil {
		t.Fatal(err)
	}
	tags := largestPaths(t, lim)
	owner := op.Owner{Area: largestPath(t, 1<<20, lim.MaxPathDepth)}
	node := op.FactRef{Author: largestID(0), Counter: 1, Index: 0}
	cases := []struct {
		name string
		kind op.Kind
		body op.Body
	}{
		{"grant", op.KindGrant, op.Body{Grant: op.Grant{Subject: largestKey(t, 0), Label: []byte(strings.Repeat("a", 63)), Caps: cs, NodeLimit: 1, DeviceLimit: 1, FactLimit: 1, Term: 1}}},
		{"enroll", op.KindEnroll, op.Body{Enroll: op.Enroll{Node: largestKey(t, 1), Owner: owner, Name: []byte(strings.Repeat("a", 63)), Tags: tags}}},
		{"pool", op.KindPool, op.Body{Pool: op.Pool{Key: largestKey(t, 2), Tags: tags, Owner: owner.Area, MemberLimit: 1}}},
		{"allow", op.KindAssert, op.Body{Assert: op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: largestPath(t, 1<<21, lim.MaxPathDepth)}, Destination: op.Tag{Path: largestPath(t, 1<<22, lim.MaxPathDepth)}, Ports: pr, Prefixes: largestPrefixes(t, lim.MaxList)}}}},
		{"route", op.KindAssert, op.Body{Assert: op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: node, Prefixes: largestPrefixes(t, lim.MaxList), DNS: ds}}}},
		{"adopt", op.KindAdopt, op.Body{Adopt: op.Adopt{Eras: es, Facts: fs}}},
		{"retract", op.KindRetract, op.Body{Retract: op.Retract{Facts: fs}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := op.Op{ChainID: []byte(strings.Repeat("c", op.MaxChainID)), Author: largestID(1 << 30), HasEra: true,
				Era: op.EraRef{Author: largestID(1 << 30), Counter: 1}, Counter: 1, NotAfter: 1, Kind: c.kind, Body: c.body}
			var sigs []*sig.Signature
			for range o.Roles() {
				sigs = append(sigs, &sig.Signature{})
			}
			b := op.AppendEnvelope(nil, &o, nil, sigs)
			var e op.Envelope
			if err := e.Decode(b, &lim); err != nil {
				t.Fatalf("decode %d bytes: %v", len(b), err)
			}
			t.Logf("%s: %d bytes (%.1f KiB), hex %d bytes", c.name, len(b), float64(len(b))/1024, 2*len(b))
		})
	}
}
