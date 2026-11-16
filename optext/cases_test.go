package optext_test

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func pub(b byte) op.PubKey {
	k := make([]byte, sig.Ed25519KeySize)
	for i := range k {
		k[i] = b
	}
	return must(op.NewPubKey(sig.Ed25519, k))
}

func path(labels ...string) op.Path {
	return must(op.NewPath(labels...))
}

func v4(a, b, c, d byte) [16]byte {
	return [16]byte{a, b, c, d}
}

func v6(a, b byte) [16]byte {
	return [16]byte{0: a, 1: b}
}

type opCase struct {
	name string
	op   op.Op
}

func opCases() []opCase {
	alice, bob, carol := pub(1).ID(), pub(2).ID(), pub(3).ID()
	chain := []byte("writ-test")
	base := func(author op.KeyID, kind op.Kind) op.Op {
		return op.Op{ChainID: chain, Author: author, Counter: 7, NotAfter: 1767225600, Kind: kind}
	}
	withEra := func(o op.Op) op.Op {
		o.HasEra, o.Era = true, op.EraRef{Author: alice, Counter: 3}
		return o
	}
	caps := must(op.NewCaps(
		op.Cap{Action: op.ActGrant, Area: must(op.NewArea(op.AreaItem{Path: path("lab")}, op.AreaItem{Path: path("lab", "db"), Subtree: true}))},
		op.Cap{Action: op.ActEnroll, Area: must(op.NewArea(op.AreaItem{Path: path("ops"), Subtree: true}))},
		op.Cap{Action: op.ActEnrollOwn, Area: must(op.NewArea(op.AreaItem{Path: path("home")}))},
		op.Cap{Action: op.ActRule, Area: must(op.NewArea(op.AreaItem{Path: path("lab")}))},
		op.Cap{Action: op.ActRoute, Area: must(op.NewArea(op.AreaItem{Path: path("lab")}))},
		op.Cap{Action: op.ActRouteOwn},
		op.Cap{Action: op.ActPool, Area: must(op.NewArea(op.AreaItem{Path: path("ci")}))},
	))
	ref := func(author op.KeyID, counter uint64, index uint32) op.FactRef {
		return op.FactRef{Author: author, Counter: counter, Index: index}
	}
	var cs []opCase
	add := func(name string, o op.Op) { cs = append(cs, opCase{name, o}) }

	o := base(op.KeyID{}, op.KindGrant)
	o.Body.Grant = op.Grant{Subject: pub(1), Label: []byte("alice"), Caps: caps, NodeLimit: 10, DeviceLimit: 3, FactLimit: 100, Term: 1798761600}
	add("grant by root with a label", o)

	o = withEra(base(bob, op.KindGrant))
	o.Body.Grant = op.Grant{Subject: pub(3), Caps: must(op.NewCaps(op.Cap{Action: op.ActRouteOwn})), Term: 1}
	add("grant in an era", o)

	o = base(alice, op.KindGrant)
	o.Body.Grant = op.Grant{Subject: pub(2)}
	add("grant without caps", o)

	o = withEra(base(alice, op.KindExtend))
	o.Body.Extend = op.Extend{Era: op.EraRef{Author: bob, Counter: 2}, Term: 1800000000}
	add("extend", o)

	o = withEra(base(alice, op.KindRevokeEra))
	o.Body.RevokeEra = op.RevokeEra{Era: op.EraRef{Author: op.KeyID{}, Counter: 1}}
	add("revoke-era", o)

	o = base(op.KeyID{}, op.KindRevokeSubject)
	o.Body.RevokeSubject = op.RevokeSubject{Subject: carol}
	add("revoke-subject", o)

	o = withEra(base(alice, op.KindEnroll))
	o.Body.Enroll = op.Enroll{Node: pub(4), WireGuard: [32]byte{0xab, 31: 0xcd}, Owner: op.Owner{Personal: true, Subject: alice},
		Name: []byte("laptop"), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 9},
		Tags: must(op.NewPaths(path("lab"), path("lab", "web"))), HasReplace: true, Replace: op.Replace{Node: ref(alice, 4, 0), Transfer: true}}
	add("enroll personal, tags, IPv4, replace", o)

	o = withEra(base(bob, op.KindEnroll))
	o.Body.Enroll = op.Enroll{Node: pub(5), Owner: op.Owner{Area: path("ops", "eu")}, Name: []byte("srv-1"),
		HasReplace: true, Replace: op.Replace{Node: ref(bob, 1, 2)}}
	add("enroll in an area, replace without transfer", o)

	o = withEra(base(alice, op.KindPool))
	o.Body.Pool = op.Pool{Key: pub(6), Owner: path("ci"), Tags: must(op.NewPaths(path("ci", "runner"))), MemberLimit: 50}
	add("pool", o)

	o = withEra(base(alice, op.KindPool))
	o.Body.Pool = op.Pool{Key: pub(6), Owner: path("ci")}
	add("pool without tags", o)

	o = withEra(base(alice, op.KindAssert))
	o.Body.Assert.Fact = op.Fact{Kind: op.FactTag, Tag: path("lab", "db"), Node: ref(bob, 9, 0)}
	add("assert tag", o)

	o = withEra(base(alice, op.KindAssert))
	o.Body.Assert.Fact = op.Fact{Kind: op.FactAllow,
		Source:      op.Tag{Kind: op.UserTag, Subject: bob},
		Destination: op.Tag{Kind: op.PathTag, Path: path("lab")},
		Ports: must(op.NewPortRanges(op.PortRange{Proto: 1}, op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22},
			op.PortRange{Proto: op.ProtoTCP, Low: 8000, High: 8080}, op.PortRange{Proto: op.ProtoUDP, Low: 53, High: 53})),
		Prefixes: must(op.NewPrefixes(op.Prefix{Addr: v4(10, 1, 0, 0), Size: 4, Bits: 16}, op.Prefix{Addr: v6(0xfd, 0x7a), Size: 16, Bits: 16}))}
	add("assert allow", o)

	o = withEra(base(alice, op.KindAssert))
	o.Body.Assert.Fact = op.Fact{Kind: op.FactAllow,
		Source:      op.Tag{Kind: op.UserTag, Subject: op.KeyID{}},
		Destination: op.Tag{Kind: op.UserTag, Subject: carol}}
	add("assert allow without ports and prefixes", o)

	o = withEra(base(alice, op.KindAssert))
	o.Body.Assert.Fact = op.Fact{Kind: op.FactRoute, Node: ref(alice, 5, 1),
		Prefixes: must(op.NewPrefixes(op.Prefix{Addr: v4(0, 0, 0, 0), Size: 4, Bits: 0}, op.Prefix{Addr: v4(192, 168, 1, 0), Size: 4, Bits: 24})),
		DNS:      must(op.NewAddresses(op.Address{Addr: v4(192, 168, 1, 1), Size: 4}, op.Address{Addr: [16]byte{0: 0xfd, 15: 1}, Size: 16}))}
	add("assert route with DNS", o)

	o = withEra(base(alice, op.KindAssert))
	o.Body.Assert.Fact = op.Fact{Kind: op.FactRoute, Node: ref(alice, 5, 1),
		Prefixes: must(op.NewPrefixes(op.Prefix{Addr: v6(0x20, 0x01), Size: 16, Bits: 16}))}
	add("assert route without DNS", o)

	o = withEra(base(alice, op.KindAssert))
	o.Body.Assert.Fact = op.Fact{Kind: 9}
	add("assert of an unknown fact kind", o)

	o = withEra(base(alice, op.KindRetract))
	o.Body.Retract = op.Retract{Facts: must(op.NewFactRefs(ref(alice, 2, 0), ref(alice, 2, 1)))}
	add("retract", o)

	o = withEra(base(alice, op.KindRetire))
	o.Body.Retire = op.Retire{Node: ref(op.KeyID{}, 1, 3)}
	add("retire", o)

	o = withEra(base(alice, op.KindAdopt))
	o.Body.Adopt = op.Adopt{Eras: must(op.NewEraRefs(op.EraRef{Author: bob, Counter: 1})), Facts: must(op.NewFactRefs(ref(bob, 4, 0)))}
	add("adopt", o)

	o = withEra(base(alice, op.KindAdopt))
	add("adopt nothing", o)

	o = base(op.KeyID{}, op.KindAnchorSet)
	o.Body.AnchorSet = op.AnchorSet{Remove: must(op.NewValidators(op.ValidatorKey{1})),
		Add: must(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{2, 31: 9}, Freshness: pub(7)}))}
	add("anchor-set", o)

	o = base(op.KeyID{}, op.KindAnchorSet)
	o.Body.AnchorSet = op.AnchorSet{Remove: must(op.NewValidators()),
		Add: must(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{3}, Freshness: pub(7), HasEndpoint: true,
			Endpoint: op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}, Port: 26662, P2PPort: 26656, NodeID: [20]byte{0xab, 19: 0xcd}}},
			op.Anchor{Validator: op.ValidatorKey{4}, Freshness: pub(8), HasEndpoint: true,
				Endpoint: op.Endpoint{Addr: op.Address{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 7}, Size: 16}, Port: 443, P2PPort: 26656, NodeID: [20]byte{1, 2, 3}}}))}
	add("anchor-set with addresses", o)

	o = base(op.KeyID{}, op.KindRootKeys)
	o.Body.RootKeys = op.RootKeys{Keys: must(op.NewPubKeys(pub(8), pub(9))), Threshold: 2}
	add("root-keys", o)

	o = base(alice, 5)
	add("an unknown kind", o)

	o = base(alice, 200)
	add("a kind beyond the names", o)
	return cs
}
