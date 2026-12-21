package opgen

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

type Sized struct {
	Name     string
	Kind     op.Kind
	Envelope []byte
	Root     []byte
	Authored []byte
}

func largestLabel(i, depth int) string {
	s := fmt.Sprintf("l%d-%d-", i, depth)
	return s + strings.Repeat("a", codec.MaxLabelSize-len(s))
}

func largestPath(i, depth int) op.Path {
	labels := make([]string, depth)
	for d := range labels {
		labels[d] = largestLabel(i, d)
	}
	return Path(labels...)
}

func largestPaths(lim op.Limits, seed int) op.Paths {
	items := make([]op.Path, lim.MaxList)
	for i := range items {
		items[i] = largestPath(seed*lim.MaxList+i, lim.MaxPathDepth)
	}
	return must(op.NewPaths(items...))
}

func largestArea(lim op.Limits, seed int) op.Area {
	items := make([]op.AreaItem, lim.MaxList)
	for i := range items {
		items[i] = op.AreaItem{Path: largestPath(seed*lim.MaxList+i, lim.MaxPathDepth), Subtree: true}
	}
	return must(op.NewArea(items...))
}

func largestKey(i int) op.PubKey {
	return NewP256(fmt.Sprintf("writ/opgen/largest %d", i)).Pub
}

func largestID(i int) op.KeyID {
	var id op.KeyID
	for k := range id {
		id[k] = 0xff
	}
	binary.BigEndian.PutUint64(id[:], uint64(i)+1)
	return id
}

func largestPrefixes(n int) op.Prefixes {
	items := make([]op.Prefix, n)
	for i := range items {
		items[i] = op.Prefix{Size: 16, Bits: 128}
		items[i].Addr[0] = 0x20
		binary.BigEndian.PutUint64(items[i].Addr[8:], uint64(i)+1)
	}
	return must(op.NewPrefixes(items...))
}

func largestFact(i int) op.FactRef {
	return op.FactRef{Author: largestID(i), Counter: math.MaxUint32, Index: math.MaxUint32}
}

func largestEra(i int) op.EraRef {
	return op.EraRef{Author: largestID(i), Counter: math.MaxUint32}
}

func Largest(lim op.Limits) []Sized {
	var ports []op.PortRange
	for i := range lim.MaxList {
		ports = append(ports, op.PortRange{Proto: op.ProtoTCP, Low: uint16(2*i + 1), High: uint16(2*i + 1)})
	}
	var dns []op.Address
	for i := range op.MaxDNS {
		a := op.Address{Size: 16}
		a.Addr[0], a.Addr[15] = 0x20, byte(i+1)
		dns = append(dns, a)
	}
	var caps []op.Cap
	for i, act := range []op.Action{op.ActGrant, op.ActEnroll, op.ActEnrollOwn, op.ActRule, op.ActRoute, op.ActPool} {
		caps = append(caps, op.Cap{Action: act, Area: largestArea(lim, i)})
	}
	caps = append(caps, op.Cap{Action: op.ActRouteOwn})
	var eras []op.EraRef
	var facts []op.FactRef
	var removed []op.ValidatorKey
	for i := range lim.MaxList {
		eras = append(eras, largestEra(i))
		facts = append(facts, largestFact(i))
		var v op.ValidatorKey
		binary.BigEndian.PutUint64(v[:], uint64(i)+1)
		removed = append(removed, v)
	}
	var added []op.Anchor
	var roots []op.PubKey
	for i := range op.MaxSignatures {
		var v op.ValidatorKey
		v[0] = 0xff
		binary.BigEndian.PutUint64(v[8:], uint64(i)+1)
		e := op.Endpoint{Addr: op.Address{Size: 16}, Port: math.MaxUint16, P2PPort: math.MaxUint16 - 1}
		e.Addr.Addr[0] = 0x20
		e.Addr.Addr[15] = byte(i + 1)
		for k := range e.NodeID {
			e.NodeID[k] = byte(i + 1)
		}
		added = append(added, op.Anchor{Validator: v, Freshness: largestKey(1000 + i), HasEndpoint: true, Endpoint: e})
		roots = append(roots, largestKey(2000+i))
	}
	tags := largestPaths(lim, 1<<10)
	name := []byte(strings.Repeat("a", codec.MaxLabelSize))
	enroll := op.Enroll{Node: largestKey(1), Owner: op.Owner{Area: largestPath(1<<20, lim.MaxPathDepth)}, Name: name,
		HasIPv4: true, IPv4: [4]byte{100, 64, 255, 255}, Tags: tags, HasReplace: true, Replace: op.Replace{Node: largestFact(1 << 23), Transfer: true}}
	for k := range enroll.WireGuard {
		enroll.WireGuard[k] = 0xff
	}
	return []Sized{
		envelope("grant", op.KindGrant, op.Body{Grant: op.Grant{Subject: largestKey(0), Label: name, Caps: must(op.NewCaps(caps...)),
			NodeLimit: math.MaxUint32, DeviceLimit: math.MaxUint32, FactLimit: math.MaxUint32, Term: math.MaxUint64}}),
		envelope("extend", op.KindExtend, op.Body{Extend: op.Extend{Era: largestEra(1 << 24), Term: math.MaxUint64}}),
		envelope("revoke era", op.KindRevokeEra, op.Body{RevokeEra: op.RevokeEra{Era: largestEra(1 << 24)}}),
		envelope("revoke subject", op.KindRevokeSubject, op.Body{RevokeSubject: op.RevokeSubject{Subject: largestID(1 << 24)}}),
		envelope("enroll", op.KindEnroll, op.Body{Enroll: enroll}),
		envelope("pool", op.KindPool, op.Body{Pool: op.Pool{Key: largestKey(2), Tags: tags, Owner: enroll.Owner.Area, MemberLimit: math.MaxUint32}}),
		envelope("allow", op.KindAssert, op.Body{Assert: op.Assert{Fact: op.Fact{Kind: op.FactAllow,
			Source: op.Tag{Path: largestPath(1<<21, lim.MaxPathDepth)}, Destination: op.Tag{Path: largestPath(1<<22, lim.MaxPathDepth)},
			Ports: must(op.NewPortRanges(ports...)), Prefixes: largestPrefixes(lim.MaxList)}}}),
		envelope("tag", op.KindAssert, op.Body{Assert: op.Assert{Fact: op.Fact{Kind: op.FactTag, Node: largestFact(1 << 27), Tag: largestPath(1<<27, lim.MaxPathDepth)}}}),
		envelope("route", op.KindAssert, op.Body{Assert: op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: largestFact(1 << 25),
			Prefixes: largestPrefixes(lim.MaxList), DNS: must(op.NewAddresses(dns...))}}}),
		envelope("retract", op.KindRetract, op.Body{Retract: op.Retract{Facts: must(op.NewFactRefs(facts...))}}),
		envelope("retire", op.KindRetire, op.Body{Retire: op.Retire{Node: largestFact(1 << 26)}}),
		envelope("adopt", op.KindAdopt, op.Body{Adopt: op.Adopt{Eras: must(op.NewEraRefs(eras...)), Facts: must(op.NewFactRefs(facts...))}}),
		envelope("anchor set", op.KindAnchorSet, op.Body{AnchorSet: op.AnchorSet{Remove: must(op.NewValidators(removed...)), Add: must(op.NewAnchors(added...))}},
			op.Body{AnchorSet: op.AnchorSet{Remove: must(op.NewValidators(removed...)), Add: must(op.NewAnchors(added[1:]...))}}),
		envelope("root keys", op.KindRootKeys, op.Body{RootKeys: op.RootKeys{Keys: must(op.NewPubKeys(roots...)), Threshold: op.MaxSignatures}},
			op.Body{RootKeys: op.RootKeys{Keys: must(op.NewPubKeys(roots[1:]...)), Threshold: op.MaxSignatures - 1}}),
		envelope("upgrade", op.KindUpgrade, op.Body{Upgrade: op.Upgrade{Version: math.MaxUint64, At: math.MaxUint64}}),
	}
}

func envelope(name string, k op.Kind, b op.Body, authoredBody ...op.Body) Sized {
	var zero sig.Signature
	rootSigs := make([]op.RootSig, op.MaxSignatures)
	for i := range rootSigs {
		rootSigs[i] = op.RootSig{Index: uint8(i), Sig: &zero}
	}
	o := op.Op{ChainID: []byte(strings.Repeat("c", op.MaxChainID)), Counter: math.MaxUint32, NotAfter: math.MaxUint64, Kind: k, Body: b}
	sigs := func() []*sig.Signature {
		s := make([]*sig.Signature, o.Roles())
		for i := range s {
			s[i] = &zero
		}
		return s
	}
	out := Sized{Name: name, Kind: k, Root: op.AppendEnvelope(nil, &o, rootSigs, sigs())}
	if len(authoredBody) > 0 {
		o.Body = authoredBody[0]
	}
	o.Author, o.HasEra, o.Era = largestID(1<<30), true, largestEra(1<<30)
	out.Authored = op.AppendEnvelope(nil, &o, nil, sigs())
	out.Envelope = out.Root
	if len(out.Authored) > len(out.Root) {
		out.Envelope = out.Authored
	}
	return out
}
