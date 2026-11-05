package authz

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type holders struct {
	*fixture
	area, labNode, device, bobDevice, pool, gone, tag, inv state.FID
	frank, gina                                            state.KID
	frankEra, ginaEra                                      state.EID
	frankDevice, gonePool                                  state.FID
}

func newHolders(t testing.TB) *holders {
	f := newFixture(t)
	h := &holders{fixture: f}
	h.area = f.node(f.alice, f.top, state.NoKey, f.dev)
	h.labNode = f.node(f.carol, f.narrow, state.NoKey, f.lab)
	h.device = f.node(f.alice, f.top, f.alice, op.Path{})
	h.bobDevice = f.node(f.bob, f.child, f.bob, op.Path{})
	h.pool = f.pool(f.alice, f.top, f.corp, 2)
	h.gone = f.node(f.alice, f.top, state.NoKey, f.dev)
	h.tag = f.tag(f.alice, f.top, h.area, path(t, "corp", "dev", "web"))
	h.inv = f.invite(f.alice, f.top, &op.Invite{Key: pub("invite"), Owner: f.corp, Enrollments: 1, Expiry: now + day})
	h.frank, h.gina = f.subject("frank"), f.subject("gina")
	h.frankEra = f.era(eraSpec{subject: h.frank, issuer: state.NoEra, limit: 5, caps: capsOf(t,
		capOf(t, op.ActEnroll, true, "corp"), capOf(t, op.ActEnrollOwn, true, "corp"))})
	h.ginaEra = f.era(eraSpec{subject: h.gina, issuer: state.NoEra, limit: 5, caps: capsOf(t, capOf(t, op.ActInvite, true, "corp"))})
	h.frankDevice = f.node(f.alice, f.top, h.frank, op.Path{})
	h.gonePool = f.pool(f.alice, f.top, f.corp, 1)
	f.s.Retire(h.gone, now)
	f.s.Retire(h.gonePool, now)
	return h
}

func (h *holders) ref(id state.FID) op.FactRef {
	return h.refs[id]
}

func TestFactRight(t *testing.T) {
	h := newHolders(t)
	x := path(t, "corp", "x")
	lan, err := op.NewPrefixes(prefix(4, 24, 192, 168, 1))
	if err != nil {
		t.Fatal(err)
	}
	pathTag := func(p op.Path) op.Tag { return op.Tag{Kind: op.PathTag, Path: p} }
	userTag := func(name string) op.Tag { return op.Tag{Kind: op.UserTag, Subject: pub(name).ID()} }
	alice, bob, carol := h.as(h.alice, h.top), h.as(h.bob, h.child), h.as(h.carol, h.narrow)
	cases := []struct {
		name   string
		a      Actor
		b      op.Fact
		assert bool
		want   Verdict
	}{
		{"tag on a node in the area", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.area), Tag: x}, true, OK},
		{"tag outside the area", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.area), Tag: h.lab}, true, NoRight},
		{"tag on a node outside the area", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.labNode), Tag: x}, true, NoRight},
		{"tag by the issued era inside its area", bob, op.Fact{Kind: op.FactTag, Node: h.ref(h.area), Tag: path(t, "corp", "dev", "y")}, true, OK},
		{"tag by the issued era outside its area", bob, op.Fact{Kind: op.FactTag, Node: h.ref(h.area), Tag: x}, true, NoRight},
		{"route on a node in the area", alice, op.Fact{Kind: op.FactRoute, Node: h.ref(h.area), Prefixes: lan}, true, OK},
		{"route on a node outside the area", alice, op.Fact{Kind: op.FactRoute, Node: h.ref(h.labNode), Prefixes: lan}, true, NoRight},
		{"route without the route right", bob, op.Fact{Kind: op.FactRoute, Node: h.ref(h.area), Prefixes: lan}, true, NoRight},
		{"tag on own device", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.device), Tag: x}, true, OK},
		{"tag on own device outside", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.device), Tag: h.lab}, true, NoRight},
		{"tag on another's device", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.bobDevice), Tag: x}, true, NoRight},
		{"route on own device", alice, op.Fact{Kind: op.FactRoute, Node: h.ref(h.device), Prefixes: lan}, true, OK},
		{"route on own device with enroll own only", h.as(h.frank, h.frankEra), op.Fact{Kind: op.FactRoute, Node: h.ref(h.frankDevice), Prefixes: lan}, true, NoRight},
		{"tag on a pool by the enroll right", h.as(h.frank, h.frankEra), op.Fact{Kind: op.FactTag, Node: h.ref(h.pool), Tag: x}, true, NoRight},
		{"tag on a retired pool", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.gonePool), Tag: x}, true, BadState},
		{"tag on a retired pool kept", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.gonePool), Tag: x}, false, OK},
		{"route on own device without the right", bob, op.Fact{Kind: op.FactRoute, Node: h.ref(h.bobDevice), Prefixes: lan}, true, NoRight},
		{"unknown node", alice, op.Fact{Kind: op.FactTag, Node: op.FactRef{Author: pub("nobody").ID(), Counter: 1}, Tag: x}, true, BadRef},
		{"a fact that is not a holder", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.tag), Tag: x}, true, BadState},
		{"tag on a pool", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.pool), Tag: x}, true, OK},
		{"tag on a pool outside", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.pool), Tag: h.lab}, true, NoRight},
		{"tag on a pool without the pool right", bob, op.Fact{Kind: op.FactTag, Node: h.ref(h.pool), Tag: h.dev}, true, NoRight},
		{"route on a pool", alice, op.Fact{Kind: op.FactRoute, Node: h.ref(h.pool), Prefixes: lan}, true, BadState},
		{"route on a pool kept", alice, op.Fact{Kind: op.FactRoute, Node: h.ref(h.pool), Prefixes: lan}, false, BadState},
		{"tag on a retired node", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.gone), Tag: x}, true, BadState},
		{"tag on a retired node kept", alice, op.Fact{Kind: op.FactTag, Node: h.ref(h.gone), Tag: x}, false, OK},
		{"allow in the area", alice, op.Fact{Kind: op.FactAllow, Source: pathTag(h.lab), Destination: pathTag(h.dev)}, true, OK},
		{"allow outside the area", alice, op.Fact{Kind: op.FactAllow, Source: pathTag(h.dev), Destination: pathTag(h.lab)}, true, NoRight},
		{"allow without the rule right", carol, op.Fact{Kind: op.FactAllow, Source: pathTag(h.dev), Destination: pathTag(h.lab)}, true, NoRight},
		{"allow through a route", alice, op.Fact{Kind: op.FactAllow, Source: pathTag(h.dev), Destination: pathTag(h.dev), Prefixes: lan}, true, OK},
		{"allow from an unknown user", alice, op.Fact{Kind: op.FactAllow, Source: userTag("nobody"), Destination: pathTag(h.dev)}, true, BadRef},
		{"allow from a known user", alice, op.Fact{Kind: op.FactAllow, Source: userTag("bob"), Destination: pathTag(h.dev)}, true, OK},
		{"allow to oneself", alice, op.Fact{Kind: op.FactAllow, Source: userTag("bob"), Destination: userTag("alice")}, true, OK},
		{"allow to oneself through a route", alice, op.Fact{Kind: op.FactAllow, Source: pathTag(h.dev), Destination: userTag("alice"), Prefixes: lan}, true, OK},
		{"allow to another user", alice, op.Fact{Kind: op.FactAllow, Source: pathTag(h.dev), Destination: userTag("bob")}, true, NoRight},
		{"allow to oneself without the right", bob, op.Fact{Kind: op.FactAllow, Source: pathTag(h.dev), Destination: userTag("bob")}, true, NoRight},
	}
	for _, tc := range cases {
		if got := h.factRight(tc.a, &tc.b, now, tc.assert); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestAdoptFact(t *testing.T) {
	h := newHolders(t)
	alice, bob, carol := h.as(h.alice, h.top), h.as(h.bob, h.child), h.as(h.carol, h.narrow)
	cases := []struct {
		name string
		a    Actor
		id   state.FID
		want Verdict
		need Need
	}{
		{"a node in the area", alice, h.area, OK, Need{Nodes: 1, Facts: 1}},
		{"a node by the issued era", bob, h.area, OK, Need{Nodes: 1, Facts: 1}},
		{"a node outside the area", carol, h.area, NoRight, Need{Nodes: 1, Facts: 1}},
		{"own device", alice, h.device, OK, Need{Nodes: 1, Devices: 1, Facts: 1}},
		{"another's device", bob, h.device, NoRight, Need{Nodes: 1, Devices: 1, Facts: 1}},
		{"another's device with enroll own", h.as(h.frank, h.frankEra), h.device, NoRight, Need{Nodes: 1, Devices: 1, Facts: 1}},
		{"a pool by the enroll right", h.as(h.frank, h.frankEra), h.pool, NoRight, Need{Nodes: 2, Facts: 1}},
		{"own device without the right", bob, h.bobDevice, NoRight, Need{Nodes: 1, Devices: 1, Facts: 1}},
		{"a pool", alice, h.pool, OK, Need{Nodes: 2, Facts: 1}},
		{"a pool without the right", bob, h.pool, NoRight, Need{Nodes: 2, Facts: 1}},
		{"a tag", alice, h.tag, OK, Need{Facts: 1}},
		{"a tag outside", carol, h.tag, NoRight, Need{Facts: 1}},
		{"an invite", alice, h.inv, BadState, Need{Facts: 1}},
	}
	for _, tc := range cases {
		if got := h.r.AdoptFact(tc.a, tc.id); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
		if got := h.r.AdoptNeed(tc.id); got != tc.need {
			t.Errorf("%s: need %+v, want %+v", tc.name, got, tc.need)
		}
	}
}

func TestRetire(t *testing.T) {
	h := newHolders(t)
	cases := []struct {
		name   string
		a      Actor
		author state.KID
		id     state.FID
		want   bool
	}{
		{"by its own key", Actor{Subject: state.NoKey, Era: state.NoEra}, h.s.Node(h.area).Key, h.area, true},
		{"by the pool key", Actor{Subject: state.NoKey, Era: state.NoEra}, h.s.Pool(h.pool).Key, h.pool, true},
		{"by root", root, state.NoKey, h.area, true},
		{"by its era", h.as(h.alice, h.top), h.alice, h.area, true},
		{"by the issuer", h.as(h.alice, h.top), h.alice, h.bobDevice, true},
		{"by an issued era", h.as(h.bob, h.child), h.bob, h.area, false},
		{"own device without an era", Actor{Subject: h.alice, Era: state.NoEra}, h.alice, h.device, true},
		{"another's device without an era", Actor{Subject: h.bob, Era: state.NoEra}, h.bob, h.device, false},
		{"a node in the area without an era", Actor{Subject: h.alice, Era: state.NoEra}, h.alice, h.area, false},
		{"a pool without an era", Actor{Subject: h.alice, Era: state.NoEra}, h.alice, h.pool, false},
		{"own device under an era that is not its basis", h.as(h.frank, h.frankEra), h.frank, h.frankDevice, false},
		{"own device under another subject's era", h.as(h.carol, h.narrow), h.carol, h.device, false},
	}
	for _, tc := range cases {
		if got := h.retire(tc.a, tc.author, tc.id); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestReplace(t *testing.T) {
	h := newHolders(t)
	area := state.NodeSpec{Area: h.dev}
	cases := []struct {
		name string
		a    Actor
		old  state.FID
		spec state.NodeSpec
		want Verdict
	}{
		{"same area", h.as(h.alice, h.top), h.area, area, OK},
		{"by root", root, h.area, area, OK},
		{"another area", h.as(h.alice, h.top), h.area, state.NodeSpec{Area: h.corp}, NoRight},
		{"an area node as a device", h.as(h.alice, h.top), h.area, state.NodeSpec{Personal: true, Subject: h.alice}, NoRight},
		{"by an issued era", h.as(h.bob, h.child), h.area, area, NoRight},
		{"own device without an era", Actor{Subject: h.alice, Era: state.NoEra}, h.device, state.NodeSpec{Personal: true, Subject: h.alice}, OK},
		{"a device to another owner", h.as(h.alice, h.top), h.device, state.NodeSpec{Personal: true, Subject: h.bob}, NoRight},
		{"a device as an area node", h.as(h.alice, h.top), h.device, area, NoRight},
		{"another's device", Actor{Subject: h.bob, Era: state.NoEra}, h.device, state.NodeSpec{Personal: true, Subject: h.alice}, NoRight},
		{"a pool", h.as(h.alice, h.top), h.pool, area, BadState},
		{"a retired node", h.as(h.alice, h.top), h.gone, area, BadState},
	}
	for _, tc := range cases {
		if got := h.replace(tc.a, tc.old, &tc.spec, now); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestEnrollRights(t *testing.T) {
	h := newHolders(t)
	x, y := path(t, "corp", "x"), path(t, "corp", "dev", "y")
	alice, bob := h.as(h.alice, h.top), h.as(h.bob, h.child)
	cases := []struct {
		name string
		got  bool
		want bool
	}{
		{"own device", h.r.EnrollOwn(alice, h.alice, paths(t, x)), true},
		{"own device without tags", h.r.EnrollOwn(alice, h.alice, op.Paths{}), true},
		{"a device for another", h.r.EnrollOwn(alice, h.bob, op.Paths{}), false},
		{"own device with a tag outside", h.r.EnrollOwn(alice, h.alice, paths(t, h.lab)), false},
		{"own device without the right", h.r.EnrollOwn(bob, h.bob, op.Paths{}), false},
		{"area node", h.r.EnrollArea(alice, h.dev, paths(t, x)), true},
		{"area node by the issued era", h.r.EnrollArea(bob, h.dev, paths(t, y)), true},
		{"area node with a tag outside", h.r.EnrollArea(bob, h.dev, paths(t, x)), false},
		{"area node outside", h.r.EnrollArea(alice, h.lab, op.Paths{}), false},
		{"area node by the invite right", h.r.EnrollArea(h.as(h.gina, h.ginaEra), h.dev, op.Paths{}), false},
		{"invite by the invite right", h.r.Invite(h.as(h.gina, h.ginaEra), &op.Invite{Owner: h.dev}), true},
		{"invite", h.r.Invite(alice, &op.Invite{Owner: h.dev, Tags: paths(t, x)}), true},
		{"invite outside", h.r.Invite(alice, &op.Invite{Owner: h.lab}), false},
		{"invite without the right", h.r.Invite(bob, &op.Invite{Owner: h.dev}), false},
		{"invite without an era", h.r.Invite(Actor{Subject: h.alice, Era: state.NoEra}, &op.Invite{Owner: h.dev}), false},
		{"pool", h.r.Pool(alice, &op.Pool{Owner: h.dev, Tags: paths(t, x)}), true},
		{"pool with a tag outside", h.r.Pool(alice, &op.Pool{Owner: h.dev, Tags: paths(t, h.lab)}), false},
		{"pool without the right", h.r.Pool(bob, &op.Pool{Owner: h.dev}), false},
		{"pool by root", h.r.Pool(root, &op.Pool{Owner: h.dev}), false},
		{"own device", h.r.OwnDevice(alice, h.device), true},
		{"another's device", h.r.OwnDevice(bob, h.device), false},
		{"an area node is no device", h.r.OwnDevice(alice, h.area), false},
		{"a pool is no device", h.r.OwnDevice(alice, h.pool), false},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, tc.got, tc.want)
		}
	}
}

func TestInviteOpen(t *testing.T) {
	h := newHolders(t)
	if !h.inviteOpen(h.inv, now) || h.inviteOpen(h.inv, now+day) {
		t.Fatal("open before its expiry only")
	}
	h.s.UseInvite(h.inv)
	if h.inviteOpen(h.inv, now) {
		t.Fatal("open after its last enrollment")
	}
	two := h.invite(h.alice, h.top, &op.Invite{Key: pub("invite2"), Owner: h.corp, Enrollments: 2, Expiry: now + day})
	h.s.UseInvite(two)
	if !h.inviteOpen(two, now) {
		t.Fatal("closed with one enrollment left")
	}
	h.s.Retract(two, now)
	if h.inviteOpen(two, now) {
		t.Fatal("open after it was retracted")
	}
	three := h.invite(h.alice, h.top, &op.Invite{Key: pub("invite3"), Owner: h.corp, Enrollments: 1, Expiry: term + day})
	if h.inviteOpen(three, term) {
		t.Fatal("open after its era ended")
	}
}

func TestSubjectOf(t *testing.T) {
	h := newHolders(t)
	h.s.Rotate(h.bob, pub("bob2"))
	cases := []struct {
		name string
		tag  op.Tag
		want state.KID
	}{
		{"a path", op.Tag{Kind: op.PathTag, Path: h.dev}, state.NoKey},
		{"a subject", op.Tag{Kind: op.UserTag, Subject: pub("alice").ID()}, h.alice},
		{"the first key of a rotated subject", op.Tag{Kind: op.UserTag, Subject: pub("bob").ID()}, h.bob},
		{"a rotated key", op.Tag{Kind: op.UserTag, Subject: pub("bob2").ID()}, state.NoKey},
		{"a node key", op.Tag{Kind: op.UserTag, Subject: h.s.Key(h.s.Node(h.area).Key).ID}, state.NoKey},
		{"unknown", op.Tag{Kind: op.UserTag, Subject: pub("nobody").ID()}, state.NoKey},
	}
	for _, tc := range cases {
		if got := h.r.SubjectOf(tc.tag); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}
