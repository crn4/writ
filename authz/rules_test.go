package authz

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type fixture struct {
	*world
	alice, bob, carol, dave state.KID
	top, child, narrow      state.EID
	corp, dev, lab          op.Path
}

func newFixture(t testing.TB) *fixture {
	w := newWorld(t)
	f := &fixture{world: w, corp: path(t, "corp"), dev: path(t, "corp", "dev"), lab: path(t, "lab")}
	f.alice, f.bob, f.carol, f.dave = w.subject("alice"), w.subject("bob"), w.subject("carol"), w.subject("dave")
	all := capsOf(t,
		capOf(t, op.ActGrant, true, "corp"), capOf(t, op.ActEnroll, true, "corp"), capOf(t, op.ActEnrollOwn, true, "corp"),
		capOf(t, op.ActInvite, true, "corp"), capOf(t, op.ActRule, true, "corp"), capOf(t, op.ActRoute, true, "corp"),
		op.Cap{Action: op.ActRouteOwn}, capOf(t, op.ActPool, true, "corp"))
	f.top = w.era(eraSpec{subject: f.alice, issuer: state.NoEra, caps: all, limit: 10, guards: []state.KID{f.dave}})
	f.child = w.era(eraSpec{subject: f.bob, issuer: f.top, caps: capsOf(t, capOf(t, op.ActEnroll, true, "corp", "dev")), limit: 3})
	f.narrow = w.era(eraSpec{subject: f.carol, issuer: state.NoEra, caps: capsOf(t, capOf(t, op.ActEnroll, true, "lab")), limit: 2})
	return f
}

func (f *fixture) as(subject state.KID, era state.EID) Actor {
	return Actor{Author: subject, Subject: subject, Era: era}
}

var root = Actor{Root: true, Author: state.NoKey, Subject: state.NoKey, Era: state.NoEra}

func TestActor(t *testing.T) {
	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"member", Actor{Subject: 1, Era: 0}.Member(), true},
		{"no era", Actor{Subject: 1, Era: state.NoEra}.Member(), false},
		{"root", root.Member(), false},
		{"self", Actor{Subject: 1}.Self(1), true},
		{"other", Actor{Subject: 1}.Self(2), false},
		{"root is nobody", root.Self(state.NoKey), false},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

func TestIssue(t *testing.T) {
	f := newFixture(t)
	guard, _ := op.NewSubjects(pub("dave").ID())
	cases := []struct {
		name string
		a    Actor
		g    op.Grant
		want bool
	}{
		{"inside", f.as(f.alice, f.top), op.Grant{Caps: capsOf(t, capOf(t, op.ActEnroll, true, "corp", "dev")), NodeLimit: 10, DeviceLimit: 10, FactLimit: 10}, true},
		{"empty caps", f.as(f.alice, f.top), op.Grant{}, true},
		{"caps outside", f.as(f.alice, f.top), op.Grant{Caps: capsOf(t, capOf(t, op.ActEnroll, true, "lab"))}, false},
		{"node limit above", f.as(f.alice, f.top), op.Grant{NodeLimit: 11}, false},
		{"device limit above", f.as(f.alice, f.top), op.Grant{DeviceLimit: 11}, false},
		{"fact limit above", f.as(f.alice, f.top), op.Grant{FactLimit: 11}, false},
		{"guards only by root", f.as(f.alice, f.top), op.Grant{Guards: guard}, false},
		{"a child era cannot issue", f.as(f.bob, f.child), op.Grant{}, false},
		{"no grant right", f.as(f.carol, f.narrow), op.Grant{}, false},
		{"not a member", Actor{Subject: f.alice, Era: state.NoEra}, op.Grant{}, false},
	}
	for _, tc := range cases {
		if got := f.issue(tc.a, &tc.g); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestGuards(t *testing.T) {
	f := newFixture(t)
	max := f.s.Params().MaxGuards
	ids := make([]op.KeyID, max+1)
	for i := range ids {
		ids[i] = pub(string(rune('k' + i))).ID()
	}
	full, _ := op.NewSubjects(ids[:max]...)
	over, _ := op.NewSubjects(ids...)
	if !f.r.GuardCount(&op.Grant{Guards: full}) || f.r.GuardCount(&op.Grant{Guards: over}) {
		t.Fatalf("guard count around %d", max)
	}
	f.era(eraSpec{subject: f.dave, issuer: state.NoEra})
	erin, frank, hank := f.subject("erin"), f.subject("frank"), f.subject("hank")
	f.subject("guy")
	f.era(eraSpec{subject: erin, issuer: state.NoEra, term: now})
	closed := f.era(eraSpec{subject: frank, issuer: state.NoEra})
	f.s.CloseEra(closed, now)
	f.era(eraSpec{subject: hank, issuer: state.NoEra})
	f.era(eraSpec{subject: hank, issuer: state.NoEra, term: now})
	ivy := f.subject("ivy")
	f.era(eraSpec{subject: ivy, issuer: state.NoEra, term: now})
	f.era(eraSpec{subject: ivy, issuer: state.NoEra})
	f.s.Rotate(f.bob, pub("bob2"))
	f.s.RevokeSubject(f.carol, now)
	cases := []struct {
		name string
		id   op.KeyID
		want state.KID
		ok   bool
	}{
		{"a subject", pub("dave").ID(), f.dave, true},
		{"the first key of a rotated subject", pub("bob").ID(), f.bob, true},
		{"a rotated key", pub("bob2").ID(), state.NoKey, false},
		{"a revoked subject", pub("carol").ID(), state.NoKey, false},
		{"a subject whose era has expired", pub("erin").ID(), state.NoKey, false},
		{"a subject whose era is closed", pub("frank").ID(), state.NoKey, false},
		{"a subject without an era", pub("guy").ID(), state.NoKey, false},
		{"a subject whose newer era has expired and older era is alive", pub("hank").ID(), state.NoKey, false},
		{"a subject whose older era has expired and newer era is alive", pub("ivy").ID(), ivy, true},
		{"unknown", pub("nobody").ID(), state.NoKey, false},
		{"the root key", pub("root").ID(), state.NoKey, false},
	}
	for _, tc := range cases {
		if k, ok := f.guard(tc.id); k != tc.want || ok != tc.ok {
			t.Errorf("%s: got %v %v, want %v %v", tc.name, k, ok, tc.want, tc.ok)
		}
	}
	if k, ok := f.r.SubjectKey(pub("carol").ID()); !ok || k != f.carol {
		t.Errorf("a revoked subject is still a subject key: %v %v", k, ok)
	}
}

func TestFits(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		e    state.EID
		n    Need
		want bool
	}{
		{"nothing", f.child, Need{}, true},
		{"up to the limit", f.child, Need{Nodes: 3, Devices: 3, Facts: 3}, true},
		{"nodes over", f.child, Need{Nodes: 4}, false},
		{"devices over", f.child, Need{Devices: 4}, false},
		{"facts over", f.child, Need{Facts: 4}, false},
		{"the issuer's limit binds", f.top, Need{Nodes: 11}, false},
		{"devices only of the era itself", f.child, Need{Devices: 3}, true},
		{"nodes do not wrap", f.child, Need{Nodes: ^uint32(0)}, false},
	}
	for _, tc := range cases {
		if got := f.r.Fits(tc.e, now, tc.n); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	for i := 0; i < 8; i++ {
		f.node(f.alice, f.top, state.NoKey, f.corp)
	}
	if !f.r.Fits(f.child, now, Need{Nodes: 2}) || f.r.Fits(f.child, now, Need{Nodes: 3}) {
		t.Fatal("the issuer's usage does not bind the child")
	}
	if f.r.Fits(f.top, now, Need{Nodes: ^uint32(0) - 7}) {
		t.Fatal("usage plus need wrapped")
	}
}

func TestEntitled(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name  string
		a     Actor
		basis state.EID
		want  bool
	}{
		{"root", root, f.child, true},
		{"own era", f.as(f.bob, f.child), f.child, true},
		{"issuer", f.as(f.alice, f.top), f.child, true},
		{"the issued over its issuer", f.as(f.bob, f.child), f.top, false},
		{"stranger", f.as(f.carol, f.narrow), f.child, false},
		{"not a member", Actor{Subject: f.alice, Era: state.NoEra}, f.top, false},
	}
	for _, tc := range cases {
		if got := f.entitled(tc.a, tc.basis); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestExtend(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		a    Actor
		e    state.EID
		want bool
	}{
		{"issuer", f.as(f.alice, f.top), f.child, true},
		{"root a top era", root, f.top, true},
		{"root a child era", root, f.child, false},
		{"self", f.as(f.bob, f.child), f.child, false},
		{"stranger", f.as(f.carol, f.narrow), f.child, false},
		{"issuer without an era", Actor{Subject: f.alice, Era: state.NoEra}, f.top, false},
	}
	for _, tc := range cases {
		if got := f.extend(tc.a, tc.e); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	terms := []struct {
		name    string
		term, t uint64
		want    bool
	}{
		{"longer", term + 1, now, true},
		{"same", term, now, false},
		{"shorter", term - 1, now, false},
		{"expired era", term + day, term, false},
	}
	for _, tc := range terms {
		if got := f.extendTerm(f.child, tc.term, tc.t); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRevoke(t *testing.T) {
	f := newFixture(t)
	eras := []struct {
		name string
		a    Actor
		e    state.EID
		want bool
	}{
		{"root", root, f.child, true},
		{"issuer", f.as(f.alice, f.top), f.child, true},
		{"another era of the issuer subject", f.as(f.carol, f.narrow), f.child, false},
		{"the subject without an era", Actor{Subject: f.bob, Era: state.NoEra}, f.child, true},
		{"the subject under its era", f.as(f.bob, f.child), f.child, false},
		{"a guard", Actor{Subject: f.dave, Era: state.NoEra}, f.top, true},
		{"a guard of another era", Actor{Subject: f.dave, Era: state.NoEra}, f.child, false},
		{"a stranger", Actor{Subject: f.carol, Era: state.NoEra}, f.top, false},
	}
	for _, tc := range eras {
		if got := f.revokeEra(tc.a, tc.e); got != tc.want {
			t.Errorf("era %s: got %v, want %v", tc.name, got, tc.want)
		}
	}
	subjects := []struct {
		name    string
		a       Actor
		subject state.KID
		want    bool
	}{
		{"root", root, f.bob, true},
		{"self without an era", Actor{Subject: f.bob, Era: state.NoEra}, f.bob, true},
		{"self under an era", f.as(f.bob, f.child), f.bob, false},
		{"issuer", f.as(f.alice, f.top), f.bob, false},
		{"another subject", Actor{Subject: f.alice, Era: state.NoEra}, f.bob, false},
	}
	for _, tc := range subjects {
		if got := RevokeSubject(tc.a, tc.subject); got != tc.want {
			t.Errorf("subject %s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAdoptEra(t *testing.T) {
	f := newFixture(t)
	erin := f.subject("erin")
	issuer := f.era(eraSpec{subject: f.carol, issuer: state.NoEra, caps: capsOf(t, capOf(t, op.ActGrant, true, "corp")), limit: 5})
	orphan := f.era(eraSpec{subject: erin, issuer: issuer, caps: capsOf(t, capOf(t, op.ActEnroll, true, "corp", "dev")), limit: 3})
	wide := f.era(eraSpec{subject: erin, issuer: issuer, caps: capsOf(t, capOf(t, op.ActEnroll, true, "lab")), limit: 3})
	big := f.era(eraSpec{subject: erin, issuer: issuer, caps: capsOf(t, capOf(t, op.ActEnroll, true, "corp")), limit: 11})
	f.s.CloseEra(issuer, now)
	t1 := uint64(now + 1)
	cases := []struct {
		name      string
		a         Actor
		e         state.EID
		adoptable bool
		right     bool
	}{
		{"an orphan", f.as(f.alice, f.top), orphan, true, true},
		{"caps outside", f.as(f.alice, f.top), wide, true, false},
		{"limits above", f.as(f.alice, f.top), big, true, false},
		{"by a child era", f.as(f.bob, f.child), orphan, true, false},
		{"by an era without grant", f.as(f.carol, f.narrow), orphan, true, false},
		{"own era", f.as(erin, f.top), orphan, false, true},
		{"alive", f.as(f.alice, f.top), f.child, false, true},
	}
	for _, tc := range cases {
		if got := f.adoptable(tc.a, tc.e, t1); got != tc.adoptable {
			t.Errorf("%s: adoptable %v, want %v", tc.name, got, tc.adoptable)
		}
		if got := f.adoptEra(tc.a, tc.e); got != tc.right {
			t.Errorf("%s: right %v, want %v", tc.name, got, tc.right)
		}
	}
	if f.adoptable(f.as(f.alice, f.top), orphan, t1+f.s.Params().OrphanWindow) {
		t.Error("adoptable after the orphan window")
	}
	f.s.RevokeSubject(erin, t1)
	if f.adoptable(f.as(f.alice, f.top), orphan, t1) {
		t.Error("adoptable with a revoked subject")
	}
}

func TestHistory(t *testing.T) {
	f := newFixture(t)
	erin := f.subject("erin")
	other := f.era(eraSpec{subject: erin, issuer: state.NoEra, caps: capsOf(t, capOf(t, op.ActGrant, true, "corp"), capOf(t, op.ActEnroll, true, "corp")), limit: 10})
	alice := f.as(f.alice, f.top)
	then := f.s.Era(f.child)
	device := f.node(f.bob, f.child, f.bob, op.Path{})
	if !Extend(alice, then.Issuer) || !RevokeEra(alice, then) || !Entitled(alice, f.child, then.Issuer) {
		t.Fatal("the issuer loses its rights before the adoption")
	}
	f.s.CloseEra(f.top, now)
	f.s.AdoptEra(f.child, other, erin, now+1)
	f.s.AdoptFact(device, other, erin)
	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"extend at the issuer's position", Extend(alice, then.Issuer), true},
		{"revoke at the issuer's position", RevokeEra(alice, then), true},
		{"entitled at the issuer's position", Entitled(alice, f.child, then.Issuer), true},
		{"retire at the issuer's position", f.r.Retire(alice, device, f.child, then.Issuer), true},
		{"extend now", Extend(alice, f.s.Era(f.child).Issuer), false},
		{"revoke now", RevokeEra(alice, f.s.Era(f.child)), false},
		{"entitled now", Entitled(alice, f.child, f.s.Era(f.child).Issuer), false},
		{"retire now", f.r.Retire(alice, device, other, f.s.Era(other).Issuer), false},
		{"the adopter now", Extend(f.as(erin, other), f.s.Era(f.child).Issuer), true},
		{"a guard before revocation", Guard(state.Key{}, true), true},
		{"a guard after revocation", Guard(state.Key{RevokedAt: now}, true), false},
		{"a guard without a live era", Guard(state.Key{}, false), false},
		{"an open invite", InviteOpen(true, state.Invite{Remaining: 1, Expiry: now + 1}, now), true},
		{"an invite used up", InviteOpen(true, state.Invite{Expiry: now + 1}, now), false},
		{"an invite whose era is gone", InviteOpen(false, state.Invite{Remaining: 1, Expiry: now + 1}, now), false},
		{"adoptable at the orphan's position", Adoptable(alice, then, true, state.Key{}), true},
		{"not adoptable once its subject is revoked", Adoptable(alice, then, true, state.Key{RevokedAt: now}), false},
		{"not adoptable alive", Adoptable(alice, then, false, state.Key{}), false},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}
