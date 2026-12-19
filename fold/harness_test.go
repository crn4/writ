package fold

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const (
	start = 1_800_000_000
	day   = params.Day
)

var testChain = []byte("writ-test")

type net struct {
	t        testing.TB
	s        *state.State
	f        *Fold
	now      uint64
	privs    map[string]ed25519.PrivateKey
	counters map[string]uint64
	eras     map[string]op.EraRef
	facts    map[string]op.FactRef
	wg       byte
	strict   bool
	mirror   *Fold
	sent     []sentOp
	record   bool
	hold     bool
	held     [][]byte
	start    []state.Anchor
}

type sentOp struct {
	enc []byte
	now uint64
}

func priv(name string) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	copy(seed, name)
	return ed25519.NewKeyFromSeed(seed)
}

func newNet(t testing.TB) *net {
	t.Helper()
	return newNetAnchors(t, 1)
}

func newNetAnchors(t testing.TB, count int) *net {
	t.Helper()
	return newNetWith(t, count, func(*params.Params) {})
}

func newNetWith(t testing.TB, count int, set func(*params.Params)) *net {
	t.Helper()
	return newNetOn(t, 0, count, set)
}

func newNetOn(t testing.TB, rules uint64, count int, set func(*params.Params)) *net {
	t.Helper()
	n := &net{t: t, now: start, privs: map[string]ed25519.PrivateKey{}, counters: map[string]uint64{},
		eras: map[string]op.EraRef{}, facts: map[string]op.FactRef{}}
	p := params.Default()
	p.OrphanWindow, p.Quarantine = 2*day, 2*day
	if set != nil {
		set(&p)
	}
	anchors := n.anchors(count)
	if rules >= 1 {
		for i := range anchors {
			anchors[i].HasEndpoint, anchors[i].Endpoint = true, endpoint(203, 0, 113, byte(i+1), 26656)
		}
	}
	s, err := state.New(&state.Genesis{
		ChainID: testChain, AppVersion: rules, Params: p, RootKeys: []op.PubKey{n.pub("root")}, Threshold: 1,
		Anchors: anchors,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Commit()
	n.s, n.f = s, New(s, Ed25519P256{})
	n.start = s.Control().Anchors
	return n
}

func (n *net) newBlock() {
	n.f.startBlock()
	if n.mirror != nil {
		n.mirror.startBlock()
	}
	n.start = n.s.Control().Anchors
}

func (n *net) holder(raw []byte) string {
	for name, p := range n.privs {
		if string(p.Public().(ed25519.PublicKey)) == string(raw) {
			return name
		}
	}
	return ""
}

func (n *net) rootSigs(msg []byte) []op.RootSig {
	roots, threshold := n.s.Root()
	var out []op.RootSig
	for i, k := range roots {
		if name := n.holder(n.s.Key(k).Raw()); name != "" && len(out) < int(threshold) {
			out = append(out, op.RootSig{Index: uint8(i), Sig: n.signature(name, msg)})
		}
	}
	return out
}

func (n *net) pub(name string) op.PubKey {
	if _, ok := n.privs[name]; !ok {
		n.privs[name] = priv(name)
	}
	return op.PubKey{Alg: sig.Ed25519, Bytes: n.privs[name].Public().(ed25519.PublicKey)}
}

func (n *net) id(name string) op.KeyID {
	return n.pub(name).ID()
}

type call struct {
	author string
	era    string
	kind   op.Kind
	body   func(*op.Body)
	sign   []string
}

func (n *net) encode(c call) (op.Op, []byte, []string) {
	o := op.Op{ChainID: testChain, NotAfter: n.now + day, Kind: c.kind}
	if c.author != "root" {
		o.Author = n.id(c.author)
	}
	if c.era != "" {
		o.HasEra, o.Era = true, n.eras[c.era]
	}
	if !c.kind.IsRevoke() {
		o.Counter = n.counters[c.author] + 1
	}
	c.body(&o.Body)
	msg := op.AppendSigned(nil, &o)
	signers := c.sign
	var root []op.RootSig
	if c.author == "root" {
		root = n.rootSigs(msg)
	} else {
		signers = append([]string{c.author}, signers...)
	}
	sigs := make([]*sig.Signature, len(signers))
	for i, name := range signers {
		sigs[i] = n.signature(name, msg)
	}
	return o, op.AppendEnvelope(nil, &o, root, sigs), signers
}

func (n *net) send(c call) error {
	n.t.Helper()
	o, enc, signers := n.encode(c)
	var e op.Envelope
	lim := n.s.Control().Params.Limits
	if err := e.Decode(enc, &lim); err != nil {
		n.t.Fatalf("encoding kind %d, %d signers: %v", c.kind, len(signers), err)
	}
	if n.record {
		n.sent = append(n.sent, sentOp{enc, n.now})
	}
	if n.hold {
		n.held = append(n.held, enc)
		if !c.kind.IsRevoke() {
			n.counters[c.author] = o.Counter
		}
		return nil
	}
	var before [32]byte
	if n.strict {
		before = n.s.Commit()
	}
	err := n.f.Apply(&e, n.now)
	if n.mirror != nil {
		if m := n.mirror.Apply(&e, n.now); m != err {
			n.t.Fatalf("kind %d by %s: the restored state says %v, the full history %v", c.kind, c.author, m, err)
		}
	}
	if err != nil {
		if n.strict && n.s.Commit() != before {
			n.t.Fatalf("rejected kind %d by %s changed the state: %v", c.kind, c.author, err)
		}
		return err
	}
	n.sameSigners(&o, signers)
	if !c.kind.IsRevoke() {
		n.counters[c.author] = o.Counter
	}
	return nil
}

func (n *net) sameSigners(o *op.Op, signers []string) {
	n.t.Helper()
	var replaced op.KeyID
	if o.Kind == op.KindEnroll && o.Body.Enroll.HasReplace && o.Body.Enroll.Replace.Transfer {
		replaced = n.id(signers[len(signers)-1])
	}
	got := o.AppendSigners(nil, replaced)
	if len(got) != len(signers) || len(got) != o.Roles() {
		n.t.Fatalf("kind %d: %d signer slots, %d signers, %d roles", o.Kind, len(got), len(signers), o.Roles())
	}
	for i, name := range signers {
		if got[i] != n.id(name) {
			n.t.Fatalf("kind %d: slot %d is not %s", o.Kind, i, name)
		}
	}
}

func (n *net) signature(name string, msg []byte) *sig.Signature {
	var s sig.Signature
	copy(s[:], ed25519.Sign(n.privs[name], msg))
	return &s
}

func (n *net) fail(c call, want error) {
	n.t.Helper()
	before := n.s.Mark()
	if err := n.send(c); err != want {
		n.t.Fatalf("kind %d by %s: got %v, want %v", c.kind, c.author, err, want)
	}
	if n.s.Mark() != before {
		n.t.Fatalf("failed operation changed the state")
	}
}

func (n *net) lastRef(author string) (op.KeyID, uint64) {
	if author == "root" {
		return op.KeyID{}, n.counters["root"]
	}
	return n.id(author), n.counters[author]
}

func path(labels ...string) op.Path {
	p, err := op.NewPath(labels...)
	if err != nil {
		panic(err)
	}
	return p
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func caps(area string, acts ...op.Action) op.Caps {
	a := must(op.NewArea(op.AreaItem{Path: path(area), Subtree: true}))
	cs := make([]op.Cap, len(acts))
	for i, act := range acts {
		cs[i] = op.Cap{Action: act, Area: a}
	}
	return must(op.NewCaps(cs...))
}

var adminActs = []op.Action{op.ActGrant, op.ActEnroll, op.ActEnrollOwn, op.ActRule, op.ActRoute, op.ActPool}

func (n *net) grant(author, era, subject, eraName string, c op.Caps, limit uint32, term uint64) error {
	n.t.Helper()
	var label []byte
	if _, known := n.s.KeyByID(n.id(subject)); !known {
		label = bytes.ToLower([]byte(subject))
	}
	err := n.send(call{author: author, era: era, kind: op.KindGrant, sign: []string{subject}, body: func(b *op.Body) {
		b.Grant = op.Grant{Subject: n.pub(subject), Label: label, Caps: c, NodeLimit: limit, DeviceLimit: limit,
			FactLimit: 10 * limit, Term: term}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.eras[eraName] = op.EraRef{Author: a, Counter: cnt}
	}
	return err
}

func (n *net) enroll(author, era, name, area string, tags ...string) error {
	n.t.Helper()
	ps := make([]op.Path, len(tags))
	for i, t := range tags {
		ps[i] = path(t)
	}
	n.wg++
	owner := op.Owner{Personal: true, Subject: n.id(author)}
	if area != "" {
		owner = op.Owner{Area: path(area)}
	}
	err := n.send(call{author: author, era: era, kind: op.KindEnroll, sign: []string{name}, body: func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.pub(name), WireGuard: [32]byte{n.wg}, Owner: owner, Name: []byte(name), Tags: must(op.NewPaths(ps...))}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.facts[name] = op.FactRef{Author: a, Counter: cnt}
		for i, t := range tags {
			n.facts[name+"#"+t] = op.FactRef{Author: a, Counter: cnt, Index: uint32(i + 1)}
		}
	}
	return err
}

func (n *net) fid(name string) state.FID {
	f, ok := n.s.FactByRef(n.facts[name])
	if !ok {
		n.t.Fatalf("unknown fact %s", name)
	}
	return f
}

func (n *net) inForce(name string) bool {
	return n.s.FactInForce(n.fid(name), n.now)
}

func (n *net) revokeEra(author, era, target string) error {
	return n.send(call{author: author, era: era, kind: op.KindRevokeEra, body: func(b *op.Body) {
		b.RevokeEra = op.RevokeEra{Era: n.eras[target]}
	}})
}

func (n *net) adopt(author, era string, eras []string, facts []string) error {
	er := make([]op.EraRef, len(eras))
	for i, e := range eras {
		er[i] = n.eras[e]
	}
	fr := make([]op.FactRef, len(facts))
	for i, f := range facts {
		fr[i] = n.facts[f]
	}
	return n.send(call{author: author, era: era, kind: op.KindAdopt, body: func(b *op.Body) {
		b.Adopt = op.Adopt{Eras: must(op.NewEraRefs(er...)), Facts: must(op.NewFactRefs(fr...))}
	}})
}

func (n *net) anchors(count int) []op.Anchor {
	a := make([]op.Anchor, count)
	for i := range a {
		a[i] = op.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Freshness: n.pub("anchor-" + string(rune('a'+i)))}
	}
	return a
}
