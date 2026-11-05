package fold

import (
	"testing"

	"github.com/crn4/writ/op"
)

func term(days uint64) uint64 { return start + days*day }

func (n *net) tick(days uint64) { n.now += days * day }

func (n *net) admin(name, era string, area string, limit uint32, days uint64, guards ...string) {
	n.t.Helper()
	if err := n.grant("root", "", name, era, caps(area, adminActs...), limit, term(days), guards...); err != nil {
		n.t.Fatalf("grant %s: %v", name, err)
	}
}

func (n *net) okErr(err error) {
	n.t.Helper()
	if err != nil {
		n.t.Fatal(err)
	}
}

func (n *net) revokeSubject(author, subject string) error {
	return n.send(call{author: author, kind: op.KindRevokeSubject, body: func(b *op.Body) {
		b.RevokeSubject = op.RevokeSubject{Subject: n.id(subject)}
	}})
}

func (n *net) assertAllow(author, era, src, dst string) error {
	err := n.send(call{author: author, era: era, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow,
			Source: op.Tag{Path: path(src)}, Destination: op.Tag{Path: path(dst)},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.facts["allow:"+author] = op.FactRef{Author: a, Counter: cnt}
	}
	return err
}

func (n *net) assertTag(author, era, node, tag string) error {
	err := n.send(call{author: author, era: era, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactTag, Node: n.facts[node], Tag: path(tag)}}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.facts[node+"+"+tag] = op.FactRef{Author: a, Counter: cnt}
	}
	return err
}

func (n *net) invite(author, era, key, area string, uses uint32, tags ...string) error {
	ps := make([]op.Path, len(tags))
	for i, t := range tags {
		ps[i] = path(t)
	}
	err := n.send(call{author: author, era: era, kind: op.KindInvite, sign: []string{key}, body: func(b *op.Body) {
		b.Invite = op.Invite{Key: n.pub(key), Tags: must(op.NewPaths(ps...)), Owner: path(area), Enrollments: uses, Expiry: n.now + day}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.facts[key] = op.FactRef{Author: a, Counter: cnt}
	}
	return err
}

func (n *net) enrollByInvite(key, name string) error {
	n.wg++
	err := n.send(call{author: key, kind: op.KindEnroll, sign: []string{name}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub(name), WireGuard: [32]byte{n.wg}, ByInvite: true, Name: []byte(name)}
	}})
	if err == nil {
		a, cnt := n.lastRef(key)
		n.facts[name] = op.FactRef{Author: a, Counter: cnt}
	}
	return err
}

var (
	enrT1 = func() op.Caps { return caps("t1", op.ActEnroll, op.ActRule) }
	ownT1 = func() op.Caps { return caps("t1", op.ActEnrollOwn, op.ActRule) }
	invT1 = func() op.Caps { return caps("t1", op.ActInvite) }
)

func TestOrphanTag(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.enroll("A", "a", "n2", "t1"))
	n.okErr(n.assertTag("B", "b", "n2", "t1"))
	n.okErr(n.enroll("B", "b", "n4", "t1", "t1"))
	n.okErr(n.revokeSubject("root", "A"))
	if n.inForce("n2") || n.inForce("n2+t1") || !n.inForce("n4") || !n.inForce("n4#t1") {
		t.Fatal("revoking A must take down A's node and B's tag on it, and nothing of B's")
	}
}

func TestPuppetEra(t *testing.T) {
	n := newNet(t)
	n.admin("V", "v", "t1", 2, 6)
	n.okErr(n.grant("V", "v", "U", "u", enrT1(), 1, term(5)))
	n.okErr(n.enroll("U", "u", "n2", "t1", "t1"))
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.enroll("B", "b", "n6", "t1", "t1"))
	n.okErr(n.revokeSubject("root", "V"))
	if n.inForce("n2") || !n.inForce("n6") {
		t.Fatal("an era issued by a revoked subject must stop acting")
	}
}

func TestInviteIsNotAdoptable(t *testing.T) {
	n := newNet(t)
	n.admin("V", "v", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.invite("V", "v", "inv", "t1", 2, "t1"))
	n.okErr(n.revokeSubject("root", "V"))
	n.fail(call{author: "B", era: "b", kind: op.KindAdopt, body: func(b *op.Body) {
		b.Adopt = op.Adopt{Eras: must(op.NewEraRefs()), Facts: must(op.NewFactRefs(n.facts["inv"]))}
	}}, ErrState)
}

func TestAdoptEraOfRevokedSubject(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.grant("A", "a", "U", "u", enrT1(), 1, term(5)))
	n.okErr(n.revokeSubject("root", "A"))
	n.okErr(n.revokeSubject("root", "U"))
	n.fail(call{author: "B", era: "b", kind: op.KindAdopt, body: func(b *op.Body) {
		b.Adopt = op.Adopt{Eras: must(op.NewEraRefs(n.eras["u"])), Facts: must(op.NewFactRefs())}
	}}, ErrState)
}

func TestExtendExpiredEra(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 3)
	n.tick(3)
	n.fail(call{author: "root", kind: op.KindExtend, body: func(b *op.Body) {
		b.Extend = op.Extend{Era: n.eras["a"], Term: term(6)}
	}}, ErrState)
}

func TestRouteOnPersonalDevice(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.okErr(n.grant("A", "a", "U", "u", ownT1(), 1, term(5)))
	n.okErr(n.enroll("U", "u", "phone", ""))
	n.fail(call{author: "U", era: "u", kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: n.facts["phone"],
			Prefixes: must(op.NewPrefixes(op.Prefix{Addr: [16]byte{10}, Size: 4, Bits: 8}))}}
	}}, ErrRight)
}

func TestInviteRespectsNodeLimit(t *testing.T) {
	n := newNet(t)
	n.admin("V", "v", "t1", 1, 6)
	n.okErr(n.invite("V", "v", "inv", "t1", 3, "t1"))
	n.okErr(n.enrollByInvite("inv", "ci-1"))
	n.fail(call{author: "inv", kind: op.KindEnroll, sign: []string{"ci-2"}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub("ci-2"), WireGuard: [32]byte{200}, ByInvite: true, Name: []byte("ci-2")}
	}}, ErrLimit)
}

func TestAdoptNeedsTheRight(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t2", 2, 6)
	n.okErr(n.enroll("A", "a", "n2", "t1", "t1"))
	n.okErr(n.revokeSubject("root", "A"))
	n.fail(call{author: "B", era: "b", kind: op.KindAdopt, body: func(b *op.Body) {
		b.Adopt = op.Adopt{Eras: must(op.NewEraRefs()), Facts: must(op.NewFactRefs(n.facts["n2"]))}
	}}, ErrRight)
}

func TestAdoptOthersPersonalDevice(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.grant("A", "a", "U", "u", ownT1(), 1, term(5)))
	n.okErr(n.enroll("U", "u", "phone", ""))
	n.okErr(n.revokeEra("root", "", "a"))
	n.fail(call{author: "B", era: "b", kind: op.KindAdopt, body: func(b *op.Body) {
		b.Adopt = op.Adopt{Eras: must(op.NewEraRefs()), Facts: must(op.NewFactRefs(n.facts["phone"]))}
	}}, ErrRight)
}

func TestDeadEraCannotRetire(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.enroll("A", "a", "n2", "t1"))
	n.okErr(n.revokeEra("root", "", "a"))
	n.okErr(n.adopt("B", "b", nil, []string{"n2"}))
	n.fail(call{author: "A", era: "a", kind: op.KindRetire, body: func(b *op.Body) {
		b.Retire = op.Retire{Node: n.facts["n2"]}
	}}, ErrAuthor)
}

func TestHandover(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.enroll("A", "a", "n2", "t1", "t1"))
	n.okErr(n.enroll("A", "a", "n4", "t1", "t1"))
	n.okErr(n.assertAllow("A", "a", "t1", "t1"))
	n.okErr(n.revokeEra("A", "", "a"))
	n.okErr(n.adopt("B", "b", nil, []string{"n2", "n2#t1", "n4", "n4#t1", "allow:A"}))
	for _, f := range []string{"n2", "n2#t1", "n4", "n4#t1", "allow:A"} {
		if !n.inForce(f) {
			t.Fatalf("%s must be in force after handover", f)
		}
	}
}

func TestGuardRevokesThief(t *testing.T) {
	n := newNet(t)
	n.admin("B", "b", "t1", 2, 6)
	n.admin("A", "a", "t1", 2, 6, "B")
	n.okErr(n.enroll("A", "a", "honest", "t1", "t1"))
	n.okErr(n.enroll("A", "a", "thief", "t1", "t1"))
	n.okErr(n.revokeEra("B", "", "a"))
	n.okErr(n.revokeSubject("root", "A"))
	n.okErr(n.adopt("B", "b", nil, []string{"honest", "honest#t1"}))
	if !n.inForce("honest") || n.inForce("thief") {
		t.Fatal("only the adopted node must be in force")
	}
}

func TestGuardNeedsNewestEraAlive(t *testing.T) {
	cases := []struct {
		name  string
		setup func(n *net)
		want  error
	}{
		{"a guard with an alive era", func(n *net) { n.admin("B", "b", "t1", 2, 6) }, nil},
		{"a guard with an expired older era and an alive newer era", func(n *net) {
			n.admin("B", "b", "t1", 2, 3)
			n.admin("B", "b2", "t1", 2, 9)
			n.tick(3)
		}, nil},
		{"a guard with an expired newer era and an alive older era", func(n *net) {
			n.admin("B", "b2", "t1", 2, 9)
			n.admin("B", "b", "t1", 2, 3)
			n.tick(3)
		}, ErrRef},
		{"a guard whose only era has expired", func(n *net) {
			n.admin("B", "b", "t1", 2, 3)
			n.tick(3)
		}, ErrRef},
		{"a guard whose only era is revoked", func(n *net) {
			n.admin("B", "b", "t1", 2, 6)
			n.okErr(n.revokeEra("root", "", "b"))
		}, ErrRef},
		{"a guard whose only era lost its issuer", func(n *net) {
			n.admin("C", "c", "t1", 2, 6)
			n.okErr(n.grant("C", "c", "B", "b", caps("t1", op.ActEnroll), 1, term(5)))
			n.okErr(n.revokeEra("root", "", "c"))
		}, ErrRef},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newNet(t)
			tc.setup(n)
			before := n.s.Mark()
			err := n.grant("root", "", "A", "a", caps("t1", adminActs...), 2, term(8), "B")
			if err != tc.want {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err != nil && n.s.Mark() != before {
				t.Fatal("a refused grant changed the state")
			}
		})
	}
}

func TestGuardOutlivesItsEra(t *testing.T) {
	n := newNet(t)
	n.admin("B", "b", "t1", 2, 3)
	n.admin("A", "a", "t1", 2, 6, "B")
	n.tick(3)
	n.okErr(n.revokeEra("B", "", "a"))
	e, ok := n.s.EraByRef(n.eras["a"])
	if !ok || n.s.Era(e).ClosedAt != n.now {
		t.Fatal("a guard whose era has expired must still revoke the era it guards")
	}
}

func TestForgottenRenewal(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 3)
	n.okErr(n.grant("A", "a", "U", "u", ownT1(), 1, term(3)))
	n.okErr(n.enroll("U", "u", "phone", "", "t1"))
	n.tick(3)
	n.admin("A", "a2", "t1", 2, 9)
	n.okErr(n.grant("A", "a2", "U", "u2", ownT1(), 1, term(8)))
	n.okErr(n.adopt("U", "u2", nil, []string{"phone", "phone#t1"}))
	if !n.inForce("phone") || !n.inForce("phone#t1") {
		t.Fatal("the owner must get the device back")
	}
}

func TestCIEndsWithAuthorEra(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.okErr(n.invite("A", "a", "inv", "t1", 2, "t1"))
	n.okErr(n.enrollByInvite("inv", "ci-1"))
	n.okErr(n.revokeEra("root", "", "a"))
	if n.inForce("ci-1") {
		t.Fatal("a CI node must end with the invite author's era")
	}
	n.fail(call{author: "inv", kind: op.KindEnroll, sign: []string{"ci-2"}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub("ci-2"), WireGuard: [32]byte{201}, ByInvite: true, Name: []byte("ci-2")}
	}}, ErrState)
}

func TestForgottenAdminRenewal(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 3)
	n.okErr(n.grant("A", "a", "U", "u", ownT1(), 1, term(6)))
	n.okErr(n.enroll("U", "u", "phone", "", "t1"))
	n.okErr(n.enroll("A", "a", "server", "t1", "t1"))
	n.tick(3)
	n.admin("A", "a2", "t1", 2, 9)
	n.okErr(n.adopt("A", "a2", []string{"u"}, []string{"server", "server#t1"}))
	if !n.inForce("phone") || !n.inForce("server") {
		t.Fatal("adopting the member era must bring the member's device back")
	}
}

func TestInviteRetractedOnEraAdopt(t *testing.T) {
	for _, byTerm := range []bool{false, true} {
		n := newNet(t)
		if byTerm {
			n.admin("A", "a", "t1", 2, 3)
		} else {
			n.admin("A", "a", "t1", 2, 6)
		}
		n.admin("B", "b", "t1", 2, 9)
		n.okErr(n.grant("A", "a", "U", "u", invT1(), 2, term(6)))
		n.okErr(n.invite("U", "u", "inv", "t1", 2, "t1"))
		if byTerm {
			n.tick(3)
		} else {
			n.okErr(n.revokeEra("root", "", "a"))
		}
		if n.inForce("inv") || n.s.Fact(n.fid("inv")).GoneAt != 0 {
			t.Fatal("an orphaned invite is dead but not yet retracted")
		}
		n.okErr(n.adopt("B", "b", []string{"u"}, nil))
		if n.s.Fact(n.fid("inv")).GoneAt == 0 {
			t.Fatal("era Adopt must retract the invite")
		}
		n.fail(call{author: "inv", kind: op.KindEnroll, sign: []string{"ci"}, body: func(b *op.Body) {
			b.Enroll = op.Enroll{Node: n.pub("ci"), WireGuard: [32]byte{202}, ByInvite: true, Name: []byte("ci")}
		}}, ErrState)
	}
}

func TestInviteOnlyCannotEnroll(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.okErr(n.grant("A", "a", "U", "u", invT1(), 2, term(5)))
	if err := n.enroll("U", "u", "n", "t1"); err != ErrRight {
		t.Fatalf("direct enrollment with invite only: %v", err)
	}
}

func TestSameScriptSameAppHash(t *testing.T) {
	run := func() [32]byte {
		n := newNet(t)
		n.admin("A", "a", "t1", 2, 6)
		n.okErr(n.enroll("A", "a", "n2", "t1", "t1"))
		n.okErr(n.assertAllow("A", "a", "t1", "t1"))
		n.okErr(n.revokeEra("A", "", "a"))
		return n.s.Commit()
	}
	if first, second := run(), run(); first != second {
		t.Fatal("the same operations must give the same AppHash")
	}
}

func TestDerivedStateMatchesRebuild(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 3, 3)
	n.admin("B", "b", "t1", 3, 9, "A")
	n.okErr(n.grant("A", "a", "U", "u", ownT1(), 2, term(6)))
	n.okErr(n.enroll("U", "u", "phone", "", "t1"))
	n.okErr(n.enroll("A", "a", "server", "t1", "t1"))
	n.okErr(n.assertAllow("A", "a", "t1", "t1"))
	n.okErr(n.invite("B", "b", "inv", "t1", 2, "t1"))
	n.okErr(n.enrollByInvite("inv", "ci-1"))
	check := func(stage string) {
		t.Helper()
		n.s.Commit()
		if err := n.s.CheckDerived(n.now); err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
	}
	check("after enrollments")
	n.tick(3)
	check("after the admin era expired")
	n.okErr(n.adopt("B", "b", []string{"u"}, []string{"server", "server#t1"}))
	check("after adoption")
	n.okErr(n.revokeSubject("root", "U"))
	check("after revoking a subject")
	n.tick(3)
	check("after the orphan window")
}

func TestRotate(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.okErr(n.grant("A", "a", "U", "u", ownT1(), 1, term(5)))
	n.okErr(n.send(call{author: "U", era: "u", kind: op.KindRotate, sign: []string{"U2"}, body: func(b *op.Body) {
		b.Rotate = op.Rotate{New: n.pub("U2")}
	}}))
	if err := n.enroll("U", "u", "old-key", "", "t1"); err != ErrAuthor {
		t.Fatalf("the rotated key still acts: %v", err)
	}
	personal := func(owner string) error {
		return n.send(call{author: "U2", era: "u", kind: op.KindEnroll, sign: []string{"phone"}, body: func(b *op.Body) {
			b.Enroll = op.Enroll{Node: n.pub("phone"), WireGuard: [32]byte{77}, Owner: op.Owner{Personal: true, Subject: n.id(owner)},
				Name: []byte("phone"), Tags: must(op.NewPaths(path("t1")))}
		}})
	}
	if err := personal("U2"); err != ErrRight {
		t.Fatalf("a device owned by the new key instead of the subject: %v", err)
	}
	n.okErr(personal("U"))
	a, c := n.lastRef("U2")
	n.facts["phone"] = op.FactRef{Author: a, Counter: c}
	if f := n.s.Node(n.fid("phone")); !f.Personal || n.s.Key(f.Subject).ID != n.id("U") {
		t.Fatal("a device after Rotate belongs to the subject's first key")
	}
}
