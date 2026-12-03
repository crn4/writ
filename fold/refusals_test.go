package fold

import (
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func TestOneRootKeyCannotMeetThresholdTwice(t *testing.T) {
	n := &net{t: t, now: start, privs: map[string]ed25519.PrivateKey{}, counters: map[string]uint64{},
		eras: map[string]op.EraRef{}, facts: map[string]op.FactRef{}}
	s, err := state.New(&state.Genesis{
		ChainID: testChain, Params: params.Default(), RootKeys: []op.PubKey{n.pub("root"), n.pub("root-2")}, Threshold: 2,
		Anchors: n.anchors(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Commit()
	n.s, n.f = s, New(s, Ed25519P256{})
	o := op.Op{ChainID: testChain, NotAfter: n.now + day, Kind: op.KindGrant, Counter: 1}
	o.Body.Grant = op.Grant{Subject: n.pub("alice"), Label: []byte("alice"), Caps: caps("lab", adminActs...), NodeLimit: 2, DeviceLimit: 2,
		FactLimit: 20, Term: term(30)}
	msg := op.AppendSigned(nil, &o)
	once := n.signature("root", msg)
	enc := op.AppendEnvelope(nil, &o, []op.RootSig{{Index: 0, Sig: once}, {Index: 0, Sig: once}}, []*sig.Signature{n.signature("alice", msg)})
	var e op.Envelope
	lim := s.Control().Params.Limits
	switch err := e.Decode(enc, &lim); {
	case err == nil:
		if err := n.f.Apply(&e, n.now); err == nil {
			t.Fatal("one root key met a threshold of 2 by signing twice")
		}
	case !errors.Is(err, op.ErrUnordered):
		t.Fatalf("the same root index twice: %v", err)
	}
	if _, known := s.KeyByID(n.id("alice")); known {
		t.Fatal("the refused grant added its subject")
	}
	n.okErr(n.grant("root", "", "alice", "alice", caps("lab", adminActs...), 2, term(30)))
}

func TestGrantToItselfRefused(t *testing.T) {
	n := newNet(t)
	n.okErr(n.grant("root", "", "alice", "alice", caps("lab", adminActs...), 2, term(30)))
	n.fail(call{author: "alice", era: "alice", kind: op.KindGrant, sign: []string{"alice"}, body: func(b *op.Body) {
		b.Grant = op.Grant{Subject: n.pub("alice"), Caps: caps("lab", op.ActEnroll), Term: term(10)}
	}}, ErrRight)
	n.okErr(n.grant("alice", "alice", "bob", "bob", caps("lab", op.ActEnroll), 0, term(10)))
}

func TestGrantOverIssuerFactLimit(t *testing.T) {
	n := newNet(t)
	n.okErr(n.send(call{author: "root", kind: op.KindGrant, sign: []string{"alice"}, body: func(b *op.Body) {
		b.Grant = op.Grant{Subject: n.pub("alice"), Label: []byte("alice"), Caps: caps("lab", adminActs...), NodeLimit: 1, DeviceLimit: 1,
			FactLimit: 1, Term: term(30)}
	}}))
	n.eras["alice"] = op.EraRef{Counter: n.counters["root"]}
	grant := func(subject string) call {
		return call{author: "alice", era: "alice", kind: op.KindGrant, sign: []string{subject}, body: func(b *op.Body) {
			b.Grant = op.Grant{Subject: n.pub(subject), Label: []byte(subject), Caps: caps("lab", op.ActEnroll), Term: term(10)}
		}}
	}
	n.okErr(n.send(grant("bob")))
	n.fail(grant("carol"), ErrLimit)
}

func TestRefusalsInFold(t *testing.T) {
	n := newNet(t)
	n.okErr(n.grant("root", "", "alice", "alice", caps("lab", adminActs...), 2, term(30)))
	n.okErr(n.grant("alice", "alice", "bob", "bob", caps("lab", op.ActEnroll), 0, term(10)))
	o := op.Op{ChainID: []byte("other-chain"), NotAfter: n.now + day, Kind: op.KindGrant, Counter: n.counters["root"] + 1}
	o.Body.Grant = op.Grant{Subject: n.pub("carol"), Label: []byte("carol"), Caps: caps("lab", op.ActEnroll), Term: term(10)}
	msg := op.AppendSigned(nil, &o)
	var e op.Envelope
	lim := n.s.Control().Params.Limits
	if err := e.Decode(op.AppendEnvelope(nil, &o, n.rootSigs(msg), []*sig.Signature{n.signature("carol", msg)}), &lim); err != nil {
		t.Fatal(err)
	}
	if err := n.f.Apply(&e, n.now); err != ErrChain {
		t.Fatalf("a grant for another chain: got %v, want %v", err, ErrChain)
	}
	n.fail(call{author: "bob", era: "bob", kind: op.KindExtend, body: func(b *op.Body) {
		b.Extend = op.Extend{Era: n.eras["alice"], Term: term(40)}
	}}, ErrRight)
	n.fail(call{author: "bob", era: "bob", kind: op.KindRevokeEra, body: func(b *op.Body) {
		b.RevokeEra = op.RevokeEra{Era: n.eras["alice"]}
	}}, ErrRight)
	n.fail(call{author: "bob", kind: op.KindRevokeSubject, body: func(b *op.Body) {
		b.RevokeSubject = op.RevokeSubject{Subject: n.id("alice")}
	}}, ErrRight)
	n.okErr(n.revokeEra("root", "", "bob"))
	n.fail(call{author: "root", kind: op.KindRevokeEra, body: func(b *op.Body) {
		b.RevokeEra = op.RevokeEra{Era: n.eras["bob"]}
	}}, ErrState)
}
