package fold

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func TestRootKeysCannotBeSeizedWithNewKeys(t *testing.T) {
	n := newNet(t)
	evil := n.pub("evil")
	o := op.Op{ChainID: testChain, Counter: 1, NotAfter: n.now + day, Kind: op.KindRootKeys}
	o.Body.RootKeys = op.RootKeys{Keys: must(op.NewPubKeys(evil)), Threshold: 1}
	msg := op.AppendSigned(nil, &o)
	s := n.signature("evil", msg)
	enc := op.AppendEnvelope(nil, &o, []op.RootSig{{Index: 0, Sig: s}}, []*sig.Signature{s})
	var e op.Envelope
	lim := n.s.Control().Params.Limits
	if err := e.Decode(enc, &lim); err != nil {
		t.Fatal(err)
	}
	if err := n.f.Apply(&e, n.now); err != ErrSignature {
		t.Fatalf("root keys signed only by the new key: %v", err)
	}
}

func TestRootKeysRotation(t *testing.T) {
	n := newNet(t)
	n.ok2(call{author: "root", kind: op.KindRootKeys, sign: []string{"root-2"}, body: func(b *op.Body) {
		b.RootKeys = op.RootKeys{Keys: must(op.NewPubKeys(n.pub("root-2"))), Threshold: 1}
	}})
	n.privs["root"] = n.privs["root-2"]
	n.admin("A", "a", "t1", 1, 6)
}

func (n *net) ok2(c call) {
	n.t.Helper()
	if err := n.send(c); err != nil {
		n.t.Fatalf("kind %d by %s: %v", c.kind, c.author, err)
	}
}

func TestExpiredCINodeCountsDoNotDependOnHistory(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 30)
	n.admin("B", "b", "t1", 1, 30)
	n.okErr(n.send(call{author: "A", era: "a", kind: op.KindInvite, sign: []string{"inv"}, body: func(b *op.Body) {
		b.Invite = op.Invite{Key: n.pub("inv"), Tags: must(op.NewPaths()), Owner: path("t1"), Enrollments: 1,
			Expiry: n.now + day, NodeLifetime: 3600}
	}}))
	n.okErr(n.enrollByInvite("inv", "ci"))
	n.okErr(n.assertTag("B", "b", "ci", "t1"))
	n.okErr(n.enroll("B", "b", "srv", "t1"))
	for range 8 {
		n.okErr(n.assertAllow("B", "b", "t1", "t1"))
	}
	if err := n.assertAllow("B", "b", "t1", "t1"); err != ErrLimit {
		t.Fatalf("eleventh fact: %v", err)
	}
	n.now += 2 * 3600
	n.okErr(n.enroll("A", "a", "other", "t1"))
	n.s.Commit()
	if err := n.s.CheckDerived(n.now); err != nil {
		t.Fatal(err)
	}
	r := n.s.Rebuilt()
	r.Advance(n.now)
	if got, want := r.Usage(n.eid("b"), n.now), n.s.Usage(n.eid("b"), n.now); got != want {
		t.Fatalf("rebuilt usage %+v, incremental %+v", got, want)
	}
	n.okErr(n.assertAllow("B", "b", "t1", "t1"))
}

func (n *net) eid(name string) state.EID {
	e, ok := n.s.EraByRef(n.eras[name])
	if !ok {
		n.t.Fatalf("unknown era %s", name)
	}
	return e
}

func (n *net) replace(author, era, old, name string, transfer bool, signers ...string) error {
	n.wg++
	err := n.send(call{author: author, era: era, kind: op.KindEnroll, sign: signers, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub(name), WireGuard: [32]byte{n.wg}, Owner: op.Owner{Area: path("t1")}, Name: []byte(name),
			Tags: must(op.NewPaths()), HasReplace: true, Replace: op.Replace{Node: n.facts[old], Transfer: transfer}}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.facts[name] = op.FactRef{Author: a, Counter: cnt}
	}
	return err
}

func TestReplacementSignatureOrder(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 3, 6)
	n.okErr(n.enroll("A", "a", "srv", "t1"))
	if err := n.replace("A", "a", "srv", "srv2", true, "srv", "srv2"); err != ErrSignature {
		t.Fatalf("old key before new key: %v", err)
	}
	n.okErr(n.replace("A", "a", "srv", "srv2", true, "srv2", "srv"))
}

func TestTransferPassesOnlyTheOldName(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 4, 6)
	n.okErr(n.enroll("A", "a", "srv", "t1"))
	n.okErr(n.replace("A", "a", "srv", "other", true, "other", "srv"))
	if err := n.enroll("A", "a", "srv", "t1"); err != ErrTaken {
		t.Fatalf("a name not carried over must stay in quarantine: %v", err)
	}
	n.okErr(n.enroll("A", "a", "web", "t1"))
	n.privs["web-new"] = priv("web-new")
	if err := n.send(call{author: "A", era: "a", kind: op.KindEnroll, sign: []string{"web-new", "web"}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub("web-new"), WireGuard: [32]byte{99}, Owner: op.Owner{Area: path("t1")}, Name: []byte("web"),
			Tags: must(op.NewPaths()), HasReplace: true, Replace: op.Replace{Node: n.facts["web"], Transfer: true}}
	}}); err != nil {
		t.Fatalf("a transfer keeps the same name: %v", err)
	}
}

func TestReplacementWithoutTransferQuarantinesName(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 3, 6)
	n.okErr(n.enroll("A", "a", "srv", "t1"))
	n.privs["srv-new"] = priv("srv-new")
	err := n.send(call{author: "A", era: "a", kind: op.KindEnroll, sign: []string{"srv-new"}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub("srv-new"), WireGuard: [32]byte{98}, Owner: op.Owner{Area: path("t1")}, Name: []byte("srv"),
			Tags: must(op.NewPaths()), HasReplace: true, Replace: op.Replace{Node: n.facts["srv"]}}
	}})
	if err != ErrTaken {
		t.Fatalf("replacement without the old key must not take the name: %v", err)
	}
}

func TestAnchorSetRejectsDuplicateValidator(t *testing.T) {
	n := newNetAnchors(t, 7)
	err := n.send(call{author: "root", kind: op.KindAnchorSet, sign: []string{"dup-1", "dup-2"}, body: func(b *op.Body) {
		b.AnchorSet = op.AnchorSet{Remove: must(op.NewValidators()), Add: must(op.NewAnchors(
			op.Anchor{Validator: op.ValidatorKey{99}, Freshness: n.pub("dup-1")},
			op.Anchor{Validator: op.ValidatorKey{99}, Freshness: n.pub("dup-2")}))}
	}})
	if err != ErrTaken {
		t.Fatalf("duplicate validator: %v", err)
	}
	n.okErr(n.send(call{author: "root", kind: op.KindAnchorSet, sign: []string{"fresh-8"}, body: func(b *op.Body) {
		b.AnchorSet = op.AnchorSet{Remove: must(op.NewValidators(op.ValidatorKey{1})),
			Add: must(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{98}, Freshness: n.pub("fresh-8")}))}
	}}))
	if got := len(n.s.Control().Anchors); got != 7 {
		t.Fatalf("anchors after swap: %d", got)
	}
}

func TestGrantDeadOnArrival(t *testing.T) {
	n := newNet(t)
	if err := n.grant("root", "", "A", "a", caps("t1", adminActs...), 1, n.now); err != ErrState {
		t.Fatalf("grant with an expired term: %v", err)
	}
}

func TestRouteOwnOnPersonalDevice(t *testing.T) {
	n := newNet(t)
	subtree := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	withRouteOwn := func(acts ...op.Action) op.Caps {
		cs := []op.Cap{{Action: op.ActRouteOwn}}
		for _, a := range acts {
			cs = append(cs, op.Cap{Action: a, Area: subtree})
		}
		return must(op.NewCaps(cs...))
	}
	n.okErr(n.grant("root", "", "A", "a", withRouteOwn(adminActs...), 2, term(6)))
	n.okErr(n.grant("A", "a", "U", "u", withRouteOwn(op.ActEnrollOwn), 2, term(5)))
	n.okErr(n.enroll("U", "u", "phone", ""))
	n.okErr(n.send(call{author: "U", era: "u", kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: n.facts["phone"],
			Prefixes: must(op.NewPrefixes(op.Prefix{Addr: [16]byte{10}, Size: 4, Bits: 8}))}}
	}}))
	n.okErr(n.grant("A", "a", "W", "w", withRouteOwn(op.ActEnrollOwn), 2, term(5)))
	if err := n.send(call{author: "W", era: "w", kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: n.facts["phone"],
			Prefixes: must(op.NewPrefixes(op.Prefix{Addr: [16]byte{10}, Size: 4, Bits: 8}))}}
	}}); err != ErrRight {
		t.Fatalf("route-own over someone else's device: %v", err)
	}
}

func TestEnrollByInviteNeedsAnInviteKey(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.invite("B", "b", "inv", "t1", 2))
	for _, author := range []struct{ name, era string }{{"root", ""}, {"A", "a"}, {"A", ""}} {
		err := n.send(call{author: author.name, era: author.era, kind: op.KindEnroll, sign: []string{"stray"}, body: func(b *op.Body) {
			b.Enroll = op.Enroll{Node: n.pub("stray"), WireGuard: [32]byte{77}, ByInvite: true, Name: []byte("stray")}
		}})
		if err != ErrAuthor {
			t.Fatalf("%s: enroll by invite without an invite key: %v", author.name, err)
		}
	}
	if v := n.s.Invite(n.fid("inv")); v.Remaining != 2 {
		t.Fatalf("someone else's invite was used: %d left", v.Remaining)
	}
}

func TestTagOnExpiredCINodeIsNotAdoptable(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 30)
	n.admin("B", "b", "t1", 2, 30)
	n.okErr(n.send(call{author: "A", era: "a", kind: op.KindInvite, sign: []string{"inv"}, body: func(b *op.Body) {
		b.Invite = op.Invite{Key: n.pub("inv"), Tags: must(op.NewPaths()), Owner: path("t1"), Enrollments: 1, Expiry: n.now + day, NodeLifetime: 3600}
	}}))
	n.okErr(n.enrollByInvite("inv", "ci"))
	n.okErr(n.assertTag("A", "a", "ci", "t1"))
	n.now += 2 * 3600
	n.okErr(n.revokeEra("root", "", "a"))
	if err := n.adopt("B", "b", nil, []string{"ci+t1"}); err != ErrState {
		t.Fatalf("adopting a tag on an expired CI node: %v", err)
	}
}

func TestOwnerRetiresPersonalDeviceWithoutEra(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.grant("A", "a", "U", "u", caps("t1", op.ActEnrollOwn), 2, term(5)))
	n.okErr(n.grant("B", "b", "U", "u2", caps("t1", op.ActEnrollOwn), 2, term(5)))
	n.okErr(n.enroll("U", "u", "phone", ""))
	if err := n.send(call{author: "U", era: "u2", kind: op.KindRetire, body: func(b *op.Body) {
		b.Retire = op.Retire{Node: n.facts["phone"]}
	}}); err != ErrRight {
		t.Fatalf("owner retire under an unrelated era: %v", err)
	}
	n.okErr(n.send(call{author: "U", kind: op.KindRetire, body: func(b *op.Body) {
		b.Retire = op.Retire{Node: n.facts["phone"]}
	}}))
}

func TestAuthorCannotUseSomeoneElsesEra(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	if err := n.enroll("B", "a", "srv", "t1"); err != ErrAuthor {
		t.Fatalf("enroll under someone else's era: %v", err)
	}
}

func TestRetireTakesDownNodeFacts(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.okErr(n.enroll("A", "a", "srv", "t1"))
	n.okErr(n.assertTag("A", "a", "srv", "t1"))
	n.okErr(n.send(call{author: "A", era: "a", kind: op.KindRetire, body: func(b *op.Body) {
		b.Retire = op.Retire{Node: n.facts["srv"]}
	}}))
	if n.s.Fact(n.fid("srv+t1")).GoneAt == 0 {
		t.Fatal("a tag of a retired node stays")
	}
}

func TestAdoptEraRespectsNodeLimit(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.grant("A", "a", "U", "u", caps("t1", op.ActEnroll), 2, term(5)))
	n.okErr(n.enroll("B", "b", "own", "t1"))
	n.okErr(n.enroll("U", "u", "n1", "t1"))
	n.okErr(n.enroll("U", "u", "n2", "t1"))
	n.okErr(n.revokeEra("root", "", "a"))
	if err := n.adopt("B", "b", []string{"u"}, nil); err != ErrLimit {
		t.Fatalf("adopting an era over the node limit: %v", err)
	}
}

func TestRebuildAfterAdoptionByNewerEra(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 3, 3)
	n.okErr(n.grant("A", "a", "U", "u", ownT1(), 2, term(6)))
	n.admin("B", "b", "t1", 3, 9)
	n.tick(3)
	n.okErr(n.adopt("B", "b", []string{"u"}, nil))
	n.s.Commit()
	if err := n.s.CheckDerived(n.now); err != nil {
		t.Fatal(err)
	}
}

func TestCapsCacheFollowsRollback(t *testing.T) {
	n := newNet(t)
	n.s.Commit()
	m := n.s.Mark()
	saved := n.counters["root"]
	n.admin("A", "a", "t1", 4, 6)
	n.okErr(n.enroll("A", "a", "n1", "t1"))
	n.s.Rollback(m)
	n.counters["root"], n.counters["A"] = saved, 0
	n.admin("A", "a", "t2", 4, 6)
	if err := n.enroll("A", "a", "n2", "t1"); err != ErrRight {
		t.Fatalf("the rolled back era's caps are still used: %v", err)
	}
	n.okErr(n.enroll("A", "a", "n3", "t2"))
}

func TestCapsCacheFollowsRollbackShrink(t *testing.T) {
	n := newNet(t)
	n.s.Commit()
	m := n.s.Mark()
	saved := n.counters["root"]
	n.admin("A", "a", "team-one", 4, 6)
	n.okErr(n.enroll("A", "a", "n1", "team-one"))
	n.okErr(n.enroll("A", "a", "d1", ""))
	n.s.Rollback(m)
	n.counters["root"], n.counters["A"] = saved, 0
	if err := n.grant("root", "", "A", "a", caps("t2", op.ActEnroll), 4, term(6)); err != nil {
		t.Fatal(err)
	}
	if err := n.enroll("A", "a", "n2", "team-one"); err != ErrRight {
		t.Fatalf("old area still covered: %v", err)
	}
	if err := n.enroll("A", "a", "d2", ""); err != ErrRight {
		t.Fatalf("old EnrollOwn still held: %v", err)
	}
	n.okErr(n.enroll("A", "a", "n3", "t2"))
}

func TestNodeNeedsKeyIDs(t *testing.T) {
	n := newNet(t)
	defer func() {
		if recover() == nil {
			t.Fatal("a node without key ids was added")
		}
	}()
	n.s.AddNode(state.Fact{}, &state.NodeSpec{Key: n.pub("x")})
}
