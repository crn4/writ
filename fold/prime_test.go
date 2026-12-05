package fold

import (
	"crypto/ed25519"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func cachedSignatures(c *SigCache) int {
	k := 0
	for _, s := range c.slots {
		if s.used {
			k++
		}
	}
	return k
}

func TestPrimeTakesEverySignerWithItsKey(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 8, 6)
	n.okErr(n.enroll("A", "a", "srv", "t1"))
	cache := must(NewSigCache(Ed25519P256{}, 12))
	c := NewChain(n.s.Rebuilt(), cache, n.now)
	n.hold = true
	n.okErr(n.grant("root", "", "B", "b", caps("t1", adminActs...), 4, term(6)))
	n.okErr(n.replace("A", "a", "srv", "srv2", true, "srv2", "srv"))
	n.facts["missing"] = op.FactRef{Author: n.id("A"), Counter: 9999}
	n.okErr(n.replace("A", "a", "missing", "srv3", true, "srv3", "srv"))
	n.okErr(n.send(call{author: "ghost", kind: op.KindEnroll, sign: []string{"gnode"}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub("gnode"), WireGuard: [32]byte{200}, Owner: op.Owner{Area: path("t1")}, Name: []byte("gnode"),
			Tags: must(op.NewPaths())}
	}}))
	n.okErr(n.send(call{author: "root", kind: op.KindAnchorSet, sign: []string{"anchor-x", "anchor-y"}, body: func(b *op.Body) {
		b.AnchorSet = op.AnchorSet{Add: must(op.NewAnchors(
			op.Anchor{Validator: op.ValidatorKey{0x71}, Freshness: n.pub("anchor-x")},
			op.Anchor{Validator: op.ValidatorKey{0x72}, Freshness: n.pub("anchor-y")}))}
	}}))
	n.okErr(n.send(call{author: "root", kind: op.KindRootKeys, sign: []string{"rk1", "rk2"}, body: func(b *op.Body) {
		b.RootKeys = op.RootKeys{Keys: must(op.NewPubKeys(n.pub("rk1"), n.pub("rk2"))), Threshold: 2}
	}}))
	txs := n.take()
	c.f.prime(txs)
	if got := cachedSignatures(cache); got != 2+3+2+1+3+3 {
		t.Fatalf("%d signatures cached, want 14", got)
	}
}

func TestPrimeTakesRootKeysByIndex(t *testing.T) {
	n := &net{t: t, now: start, privs: map[string]ed25519.PrivateKey{}, counters: map[string]uint64{},
		eras: map[string]op.EraRef{}, facts: map[string]op.FactRef{}}
	p := params.Default()
	s, err := state.New(&state.Genesis{ChainID: testChain, Params: p, RootKeys: []op.PubKey{n.pub("r0"), n.pub("r1"), n.pub("r2")},
		Threshold: 2, Anchors: n.anchors(1)})
	if err != nil {
		t.Fatal(err)
	}
	s.Commit()
	cache := must(NewSigCache(Ed25519P256{}, 12))
	c := NewChain(s, cache, n.now)
	o := op.Op{ChainID: testChain, Counter: 1, NotAfter: n.now + day, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: n.pub("S"), Label: []byte("s"), Caps: caps("t1", adminActs...), NodeLimit: 1, DeviceLimit: 1,
		FactLimit: 10, Term: term(6)}
	msg := op.AppendSigned(nil, &o)
	enc := op.AppendEnvelope(nil, &o, []op.RootSig{{Index: 1, Sig: n.signature("r1", msg)}, {Index: 2, Sig: n.signature("r2", msg)}},
		[]*sig.Signature{n.signature("S", msg)})
	c.f.prime([][]byte{enc})
	if got := cachedSignatures(cache); got != 3 {
		t.Fatalf("%d signatures cached, want 3", got)
	}
	errs := make([]error, 1)
	if _, err := c.Replay([][]byte{enc}, n.now, errs); err != nil || errs[0] != nil {
		t.Fatalf("the grant by roots 1 and 2: %v %v", err, errs[0])
	}
}
