package opgen

import (
	"fmt"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

type Snap uint8

const (
	SnapAccept Snap = iota
	SnapTimeline
	SnapControlSig
	SnapOpKey
	SnapOpRight
	SnapLimitNow
	SnapControlEnd
	SnapOpAuthor
	SnapNotExpressible
)

type Lead struct {
	Tx  []byte
	Err error
}

type Vector struct {
	Name      string
	Genesis   state.Genesis
	Setup     []Block
	Height    uint64
	Time      uint64
	Lead      []Lead
	Probe     []byte
	After     []Block
	Later     uint64
	Unapplied bool
	InControl bool
	Fold      error
	Snap      Snap
	Why       string
}

const vecChain = "writ-vectors"

type vecAdd struct {
	v    byte
	ep   op.Endpoint
	bare bool
	key  *Key
}

type vecNet struct {
	g         state.Genesis
	roots     []*Key
	signers   []*Key
	bare      bool
	root      uint64
	counter   map[op.KeyID]uint64
	h, t      uint64
	blocks    []Block
	fresh     int
	lead      []Lead
	unapplied bool
	control   bool
	probed    int
}

func vecEndpoint(i byte) op.Endpoint {
	return vecEndpointAt(203, 0, 113, i)
}

func vecEndpointAt(a, b, c, d byte) op.Endpoint {
	return op.Endpoint{Addr: op.Address{Addr: [16]byte{a, b, c, d}, Size: 4}, Port: 26662, P2PPort: 26656, NodeID: [20]byte{a, b, c, d}}
}

func newVecNet(rules uint64, anchors, roots int, threshold uint8) *vecNet {
	n := &vecNet{counter: map[op.KeyID]uint64{}, t: Start}
	n.g = state.Genesis{ChainID: []byte(vecChain), AppVersion: rules, Params: params.Default(), Threshold: threshold}
	for i := range roots {
		k := NewEd25519(fmt.Sprintf("vec/r%d", i))
		n.roots = append(n.roots, k)
		n.g.RootKeys = append(n.g.RootKeys, k.Pub)
	}
	for i := range anchors {
		a := op.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Freshness: NewEd25519(fmt.Sprintf("vec/f%d", i)).Pub}
		if rules >= 1 {
			a.HasEndpoint, a.Endpoint = true, vecEndpoint(byte(i+1))
		}
		n.g.Anchors = append(n.g.Anchors, a)
	}
	n.signers = n.roots[:threshold]
	return n
}

func (n *vecNet) next(dt uint64) {
	n.h++
	n.t += dt
	n.blocks = append(n.blocks, Block{Height: n.h, Time: n.t})
}

func (n *vecNet) push(tx []byte) {
	b := &n.blocks[len(n.blocks)-1]
	b.Txs = append(b.Txs, tx)
}

func (n *vecNet) refused(tx []byte, err error) {
	n.lead = append(n.lead, Lead{Tx: tx, Err: err})
}

func (n *vecNet) op(author *Key, era *op.EraRef, kind op.Kind) op.Op {
	o := op.Op{ChainID: []byte(vecChain), NotAfter: n.t + 60, Kind: kind}
	if era != nil {
		o.HasEra, o.Era = true, *era
	}
	if kind.IsRevoke() {
		if author != nil {
			o.Author = author.ID
		}
		return o
	}
	if author == nil {
		n.root++
		o.Counter = n.root
		return o
	}
	o.Author = author.ID
	n.counter[author.ID]++
	o.Counter = n.counter[author.ID]
	return o
}

func (n *vecNet) undo(author *Key) {
	if author == nil {
		n.root--
		return
	}
	n.counter[author.ID]--
}

func (n *vecNet) sign(o *op.Op, author *Key, cosigners ...*Key) []byte {
	msg := op.AppendSigned(nil, o)
	var roots []op.RootSig
	var sigs []*sig.Signature
	if author == nil {
		for i, k := range n.signers {
			if k == nil {
				continue
			}
			s := k.Sign(msg)
			roots = append(roots, op.RootSig{Index: uint8(i), Sig: &s})
		}
	} else {
		s := author.Sign(msg)
		sigs = append(sigs, &s)
	}
	for _, k := range cosigners {
		if n.bare {
			k = NewEd25519("vec/stranger")
		}
		s := k.Sign(msg)
		sigs = append(sigs, &s)
	}
	return op.AppendEnvelope(nil, o, roots, sigs)
}

func (n *vecNet) anchors(remove []byte, adds ...vecAdd) []byte {
	return n.anchorsBy(nil, remove, adds...)
}

func (n *vecNet) anchorsBy(by *subject, remove []byte, adds ...vecAdd) []byte {
	rm := make([]op.ValidatorKey, len(remove))
	for i, v := range remove {
		rm[i] = op.ValidatorKey{v}
	}
	var items []op.Anchor
	keys := map[string]*Key{}
	for _, a := range adds {
		k := a.key
		if k == nil {
			n.fresh++
			k = NewEd25519(fmt.Sprintf("vec/new%d", n.fresh))
		}
		keys[string(k.Pub.Bytes)] = k
		items = append(items, op.Anchor{Validator: op.ValidatorKey{a.v}, Freshness: k.Pub, HasEndpoint: !a.bare, Endpoint: a.ep})
	}
	list := must(op.NewAnchors(items...))
	var cos []*Key
	for c := list.Cursor(); c.Next(); {
		cos = append(cos, keys[string(c.Anchor().Freshness.Bytes)])
	}
	var author *Key
	var era *op.EraRef
	if by != nil {
		author, era = by.key, &by.era
	}
	o := n.op(author, era, op.KindAnchorSet)
	o.Body.AnchorSet = op.AnchorSet{Remove: must(op.NewValidators(rm...)), Add: list}
	return n.sign(&o, author, cos...)
}

func (n *vecNet) probe() {
	n.probed = len(n.blocks)
}

func (n *vecNet) vector(name string, foldErr error, snap Snap) Vector {
	at := len(n.blocks)
	if n.probed != 0 {
		at = n.probed
	}
	b := n.blocks[at-1]
	probe := b.Txs[len(b.Txs)-1]
	lead := n.lead
	for _, tx := range b.Txs[:len(b.Txs)-1] {
		lead = append(lead, Lead{Tx: tx})
	}
	return Vector{Name: name, Genesis: n.g, Setup: n.blocks[:at-1], Height: b.Height, Time: b.Time, Lead: lead, Probe: probe,
		After: n.blocks[at:], Later: 10, Unapplied: n.unapplied, InControl: n.control, Fold: foldErr, Snap: snap}
}

func add(v byte) vecAdd {
	return vecAdd{v: v, ep: vecEndpoint(v)}
}

func addAt(v byte, ep op.Endpoint) vecAdd {
	return vecAdd{v: v, ep: ep}
}

func netAddress() op.Endpoint {
	ep := vecEndpoint(9)
	prm := params.Default()
	ep.Addr = op.Address{Size: 16}
	copy(ep.Addr.Addr[:], prm.NetworkPrefix[:])
	ep.Addr.Addr[15] = 1
	return ep
}

func withPorts(ep op.Endpoint, port, p2p uint16) op.Endpoint {
	ep.Port, ep.P2PPort = port, p2p
	return ep
}

func withNode(ep op.Endpoint, id byte) op.Endpoint {
	ep.NodeID = [20]byte{id, 19: id}
	return ep
}

func withNodeOf(ep, of op.Endpoint) op.Endpoint {
	ep.NodeID = of.NodeID
	return ep
}

type anchorCase struct {
	name    string
	rules   uint64
	anchors int
	fold    error
	snap    Snap
	build   func(n *vecNet)
}

func one(n *vecNet, remove []byte, adds ...vecAdd) {
	n.next(10)
	n.push(n.anchors(remove, adds...))
}

var anchorCases = []anchorCase{
	{"rules1: one added to four", 1, 4, nil, SnapAccept, func(n *vecNet) { one(n, nil, add(9)) }},
	{"rules1: one removed from four", 1, 4, nil, SnapAccept, func(n *vecNet) { one(n, []byte{4}) }},
	{"rules1: two changes on four", 1, 4, fold.ErrState, SnapTimeline, func(n *vecNet) { one(n, []byte{1}, add(9)) }},
	{"rules1: two changes on seven", 1, 7, nil, SnapAccept, func(n *vecNet) { one(n, []byte{1}, add(9)) }},
	{"rules1: three changes on nine", 1, 9, fold.ErrState, SnapTimeline, func(n *vecNet) { one(n, []byte{1, 2}, add(10)) }},
	{"rules1: three changes on three", 1, 3, nil, SnapAccept, func(n *vecNet) { one(n, []byte{1, 2}, add(9)) }},
	{"rules1: a second AnchorSet in a block", 1, 7, fold.ErrState, SnapTimeline, func(n *vecNet) {
		one(n, nil, add(9))
		n.push(n.anchors(nil, add(10)))
	}},
	{"rules1: a second AnchorSet after a replacement in the block", 1, 7, fold.ErrState, SnapTimeline, func(n *vecNet) {
		one(n, []byte{1}, add(9))
		n.push(n.anchors(nil, add(10)))
	}},
	{"rules1: an AnchorSet after a refused one in the block", 1, 4, nil, SnapAccept, func(n *vecNet) {
		n.next(10)
		n.refused(n.anchors([]byte{200}), fold.ErrRef)
		n.undo(nil)
		n.push(n.anchors(nil, add(9)))
	}},
	{"rules1: an AnchorSet in the next block", 1, 7, nil, SnapAccept, func(n *vecNet) {
		one(n, nil, add(9))
		one(n, nil, add(10))
	}},
	{"rules1: the last tenured anchor removed a day after the other came", 1, 1, fold.ErrState, SnapTimeline, func(n *vecNet) {
		one(n, nil, add(9))
		n.next(params.Day)
		n.push(n.anchors([]byte{1}))
	}},
	{"rules1: the last tenured anchor removed a second before tenure", 1, 1, fold.ErrState, SnapTimeline, func(n *vecNet) {
		one(n, nil, add(9))
		n.next(authz.AnchorTenure - 1)
		n.push(n.anchors([]byte{1}))
	}},
	{"rules1: the last tenured anchor removed at tenure", 1, 1, nil, SnapAccept, func(n *vecNet) {
		one(n, nil, add(9))
		n.next(authz.AnchorTenure)
		n.push(n.anchors([]byte{1}))
	}},
	{"rules1: a survivor keeps its tenure across a later change", 1, 1, nil, SnapAccept, func(n *vecNet) {
		one(n, nil, add(9))
		n.next(authz.AnchorTenure)
		n.push(n.anchors(nil, add(10)))
		n.next(params.Day)
		n.push(n.anchors([]byte{1}))
	}},
	{"rules1: a removed validator not in the set", 1, 4, fold.ErrRef, SnapTimeline, func(n *vecNet) { one(n, []byte{200}) }},
	{"rules1: an added anchor without an endpoint", 1, 4, fold.ErrState, SnapTimeline, func(n *vecNet) {
		one(n, nil, vecAdd{v: 9, bare: true})
	}},
	{"rules1: an added anchor at a loopback address", 1, 4, fold.ErrReserved, SnapTimeline, func(n *vecNet) {
		one(n, nil, addAt(9, vecEndpointAt(127, 0, 0, 1)))
	}},
	{"rules1: an added anchor in the network's /48", 1, 4, fold.ErrReserved, SnapTimeline, func(n *vecNet) {
		one(n, nil, addAt(9, netAddress()))
	}},
	{"rules1: an added validator already in the set", 1, 4, fold.ErrTaken, SnapTimeline, func(n *vecNet) {
		one(n, nil, addAt(2, vecEndpoint(9)))
	}},
	{"rules1: a validator removed and added back", 1, 7, fold.ErrTaken, SnapTimeline, func(n *vecNet) {
		one(n, []byte{1}, addAt(1, vecEndpoint(9)))
	}},
	{"rules1: two added anchors with one validator", 1, 7, fold.ErrTaken, SnapTimeline, func(n *vecNet) {
		one(n, nil, addAt(9, vecEndpoint(9)), addAt(9, vecEndpoint(10)))
	}},
	{"rules1: an added freshness key already in the state", 1, 4, fold.ErrTaken, SnapOpKey, func(n *vecNet) {
		n.unapplied = true
		one(n, nil, vecAdd{v: 9, ep: vecEndpoint(9), key: NewEd25519("vec/f0")})
	}},
	{"rules1: an accepted AnchorSet the state does not reflect", 1, 4, nil, SnapControlEnd, func(n *vecNet) {
		n.unapplied = true
		one(n, []byte{4})
	}},
	{"rules1: two added anchors with one freshness key", 1, 7, fold.ErrTaken, SnapNotExpressible, func(n *vecNet) {
		k := NewEd25519("vec/twice")
		one(n, nil, vecAdd{v: 9, ep: vecEndpoint(9), key: k}, vecAdd{v: 10, ep: vecEndpoint(10), key: k})
	}},
	{"rules1: an added endpoint at a kept anchor's IP", 1, 4, fold.ErrTaken, SnapTimeline, func(n *vecNet) {
		one(n, nil, addAt(9, withNode(withPorts(vecEndpoint(1), 1000, 1001), 9)))
	}},
	{"rules1: an added endpoint with a kept anchor's node ID", 1, 4, fold.ErrTaken, SnapTimeline, func(n *vecNet) {
		one(n, nil, addAt(9, withNodeOf(vecEndpoint(9), vecEndpoint(1))))
	}},
	{"rules1: two added endpoints at one IP", 1, 7, fold.ErrTaken, SnapTimeline, func(n *vecNet) {
		one(n, nil, addAt(9, vecEndpoint(9)), addAt(10, withNode(withPorts(vecEndpoint(9), 1000, 1001), 10)))
	}},
	{"rules1: two added endpoints with one node ID", 1, 7, fold.ErrTaken, SnapTimeline, func(n *vecNet) {
		one(n, nil, addAt(9, vecEndpoint(9)), addAt(10, withNodeOf(vecEndpoint(10), vecEndpoint(9))))
	}},
	{"rules1: a removed anchor's endpoint reused", 1, 7, nil, SnapAccept, func(n *vecNet) {
		one(n, []byte{1}, addAt(9, vecEndpoint(1)))
	}},
	{"rules1: an AnchorSet by a member", 1, 4, fold.ErrRight, SnapOpAuthor, func(n *vecNet) {
		n.next(10)
		a := n.grant(nil, "a", wide, 4, 10, farTerm)
		n.control = true
		n.next(10)
		n.push(n.anchorsBy(a, nil, add(9)))
	}},
	{"rules1: root signatures below the threshold", 1, 4, fold.ErrSignature, SnapControlSig, func(n *vecNet) {
		n.signers = n.signers[:1]
		one(n, nil, add(9))
	}},
	{"rules1: root signatures above the threshold", 1, 4, fold.ErrSignature, SnapControlSig, func(n *vecNet) {
		n.signers = n.roots
		one(n, nil, add(9))
	}},
	{"rules1: an added freshness key that does not sign", 1, 4, fold.ErrSignature, SnapControlSig, func(n *vecNet) {
		n.bare = true
		one(n, nil, add(9))
	}},
	{"rules0: one added to four", 0, 4, nil, SnapAccept, func(n *vecNet) { one(n, nil, vecAdd{v: 9, bare: true}) }},
	{"rules0: an added anchor with an endpoint", 0, 4, fold.ErrState, SnapTimeline, func(n *vecNet) { one(n, nil, add(9)) }},
	{"rules0: two changes on four", 0, 4, fold.ErrState, SnapTimeline, func(n *vecNet) {
		one(n, []byte{1}, vecAdd{v: 9, bare: true})
	}},
	{"rules0: two changes on seven", 0, 7, nil, SnapAccept, func(n *vecNet) {
		one(n, []byte{1}, vecAdd{v: 9, bare: true})
	}},
	{"rules0: a second AnchorSet in a block over a third", 0, 4, fold.ErrState, SnapTimeline, func(n *vecNet) {
		one(n, nil, vecAdd{v: 9, bare: true})
		n.push(n.anchors(nil, vecAdd{v: 10, bare: true}))
	}},
	{"rules0: a second AnchorSet in a block under a third", 0, 7, nil, SnapAccept, func(n *vecNet) {
		one(n, nil, vecAdd{v: 9, bare: true})
		n.push(n.anchors(nil, vecAdd{v: 10, bare: true}))
	}},
	{"rules0: a third AnchorSet in a block over a third", 0, 7, fold.ErrState, SnapTimeline, func(n *vecNet) {
		one(n, nil, vecAdd{v: 9, bare: true})
		n.push(n.anchors(nil, vecAdd{v: 10, bare: true}))
		n.push(n.anchors(nil, vecAdd{v: 11, bare: true}))
	}},
	{"rules0: an AnchorSet in the next block", 0, 4, nil, SnapAccept, func(n *vecNet) {
		one(n, nil, vecAdd{v: 9, bare: true})
		one(n, nil, vecAdd{v: 10, bare: true})
	}},
	{"rules0: a removed validator not in the set", 0, 4, fold.ErrRef, SnapTimeline, func(n *vecNet) { one(n, []byte{200}) }},
	{"rules0: two added anchors with one validator", 0, 7, fold.ErrTaken, SnapTimeline, func(n *vecNet) {
		one(n, nil, vecAdd{v: 9, bare: true}, vecAdd{v: 9, bare: true})
	}},
	{"rules0: an added validator already in the set", 0, 4, fold.ErrTaken, SnapTimeline, func(n *vecNet) {
		one(n, nil, vecAdd{v: 2, bare: true})
	}},
}

func AnchorVectors() []Vector {
	out := make([]Vector, 0, len(anchorCases))
	for _, c := range anchorCases {
		roots, threshold := 3, uint8(2)
		n := newVecNet(c.rules, c.anchors, roots, threshold)
		c.build(n)
		v := n.vector(c.name, c.fold, c.snap)
		if c.snap == SnapNotExpressible {
			v.Why = "a snapshot's state holds each key once, so an AnchorSet that adds one key twice has no state to carry it"
		}
		out = append(out, v)
	}
	return out
}

type subject struct {
	key *Key
	era op.EraRef
}

func (n *vecNet) grant(by *subject, name string, caps []Cap, nodes, facts uint32, term uint64) *subject {
	k := NewEd25519("vec/" + name)
	var author *Key
	var era *op.EraRef
	if by != nil {
		author, era = by.key, &by.era
	}
	o := n.op(author, era, op.KindGrant)
	o.Body.Grant = op.Grant{Subject: k.Pub, Label: []byte(name), Caps: Caps(caps), NodeLimit: nodes, DeviceLimit: nodes, FactLimit: facts, Term: term}
	n.push(n.sign(&o, author, k))
	ref := op.EraRef{Counter: o.Counter}
	if author != nil {
		ref.Author = author.ID
	}
	return &subject{key: k, era: ref}
}

func (n *vecNet) revoke(by *subject, target *subject) {
	var author *Key
	var era *op.EraRef
	if by != nil {
		author, era = by.key, &by.era
	}
	o := n.op(author, era, op.KindRevokeEra)
	o.Body.RevokeEra = op.RevokeEra{Era: target.era}
	n.push(n.sign(&o, author))
}

func (n *vecNet) enroll(by *subject, name, area string) op.FactRef {
	k := NewEd25519("vec/" + name)
	o := n.op(by.key, &by.era, op.KindEnroll)
	o.Body.Enroll = op.Enroll{Node: k.Pub, WireGuard: wireGuard("vec/" + name), Name: []byte(name), Tags: noPaths, Owner: op.Owner{Area: Path(area)}}
	n.push(n.sign(&o, by.key, k))
	return op.FactRef{Author: by.key.ID, Counter: o.Counter}
}

func (n *vecNet) pool(by *subject, name, area string) op.FactRef {
	k := NewEd25519("vec/" + name)
	o := n.op(by.key, &by.era, op.KindPool)
	o.Body.Pool = op.Pool{Key: k.Pub, Tags: noPaths, Owner: Path(area), MemberLimit: 1}
	n.push(n.sign(&o, by.key, k))
	return op.FactRef{Author: by.key.ID, Counter: o.Counter}
}

func (n *vecNet) adopt(by *subject, eras []op.EraRef, facts []op.FactRef) {
	var author *Key
	var era *op.EraRef
	if by != nil {
		author, era = by.key, &by.era
	}
	o := n.op(author, era, op.KindAdopt)
	o.Body.Adopt = op.Adopt{Eras: must(op.NewEraRefs(eras...)), Facts: must(op.NewFactRefs(facts...))}
	n.push(n.sign(&o, author))
}

func (n *vecNet) retire(by *subject, ref op.FactRef) {
	o := n.op(by.key, &by.era, op.KindRetire)
	o.Body.Retire = op.Retire{Node: ref}
	n.push(n.sign(&o, by.key))
}

func (n *vecNet) assert(by *subject, f op.Fact) {
	var author *Key
	var era *op.EraRef
	if by != nil {
		author = by.key
		if by.era != (op.EraRef{}) {
			era = &by.era
		}
	}
	o := n.op(author, era, op.KindAssert)
	o.Body.Assert = op.Assert{Fact: f}
	n.push(n.sign(&o, author))
}

func tagOn(node op.FactRef, labels ...string) op.Fact {
	return op.Fact{Kind: op.FactTag, Node: node, Tag: Path(labels...)}
}

func prefix4(a, b, c, d, bits byte) op.Prefix {
	p := op.Prefix{Size: 4, Bits: bits}
	p.Addr[0], p.Addr[1], p.Addr[2], p.Addr[3] = a, b, c, d
	return p
}

func address4(a, b, c, d byte) op.Address {
	return op.Address{Addr: [16]byte{a, b, c, d}, Size: 4}
}

func routeOn(node op.FactRef, p op.Prefix, dns ...op.Address) op.Fact {
	return op.Fact{Kind: op.FactRoute, Node: node, Prefixes: must(op.NewPrefixes(p)), DNS: must(op.NewAddresses(dns...))}
}

func allow(src, dst string) op.Fact {
	return op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.PathTag, Path: Path(src)}, Destination: op.Tag{Kind: op.PathTag, Path: Path(dst)},
		Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}
}

type assertCase struct {
	name  string
	fold  error
	snap  Snap
	why   string
	later uint64
	build func(n *vecNet)
}

var (
	wide    = append(Admin("t1"), Cap{"route", "t1"})
	farTerm = Start + 400*params.Day
)

func adminWithNode(n *vecNet, caps []Cap, facts uint32) (*subject, op.FactRef) {
	n.next(10)
	a := n.grant(nil, "a", caps, 4, facts, farTerm)
	n.next(10)
	return a, n.enroll(a, "n1", "t1")
}

func memberNode(n *vecNet, term uint64) (*subject, *subject, op.FactRef) {
	n.next(10)
	a := n.grant(nil, "a", wide, 4, 10, farTerm)
	n.next(10)
	end := farTerm
	if term != 0 {
		end = n.t + term
	}
	u := n.grant(a, "u", []Cap{{"enroll", "t1"}}, 2, 10, end)
	n.next(10)
	return a, u, n.enroll(u, "n1", "t1")
}

func twoAdmins(n *vecNet) (*subject, *subject, op.FactRef) {
	n.next(10)
	a := n.grant(nil, "a", wide, 4, 10, farTerm)
	b := n.grant(nil, "b", wide, 4, 10, farTerm)
	n.next(10)
	u := n.grant(a, "u", []Cap{{"enroll", "t1"}}, 2, 10, farTerm)
	n.next(10)
	return a, b, n.enroll(u, "n1", "t1")
}

func orphanNode(n *vecNet) (*subject, *subject, *subject, op.FactRef) {
	a, b, node := twoAdmins(n)
	c := n.grant(nil, "c", wide, 4, 10, farTerm)
	n.next(10)
	n.revoke(nil, a)
	return a, b, c, node
}

func netPrefix() op.Prefix {
	p := op.Prefix{Size: 16, Bits: 64}
	prm := params.Default()
	copy(p.Addr[:], prm.NetworkPrefix[:])
	return p
}

var assertCases = []assertCase{
	{"a tag on a node in force", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, tagOn(node, "t1", "x"))
	}},
	{"a tag on an unknown node", fold.ErrRef, SnapNotExpressible,
		"a snapshot's state cannot hold a tag whose node it lacks", 0, func(n *vecNet) {
			a, node := adminWithNode(n, wide, 10)
			node.Counter += 10
			n.next(10)
			n.assert(a, tagOn(node, "t1", "x"))
		}},
	{"a tag on a retired node", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 10)
		n.next(10)
		n.retire(a, node)
		n.next(10)
		n.assert(a, tagOn(node, "t1", "x"))
	}},
	{"a tag in the block that retires its node", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 10)
		n.next(10)
		n.retire(a, node)
		n.assert(a, tagOn(node, "t1", "x"))
	}},
	{"a tag on a node whose era is revoked", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		a, u, node := memberNode(n, 0)
		n.next(10)
		n.revoke(a, u)
		n.next(10)
		n.assert(a, tagOn(node, "t1", "x"))
	}},
	{"a tag before its node's era is revoked", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, u, node := memberNode(n, 0)
		n.next(10)
		n.assert(a, tagOn(node, "t1", "x"))
		n.probe()
		n.next(10)
		n.revoke(a, u)
	}},
	{"a revoke and a tag at one block time", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		a, u, node := memberNode(n, 0)
		n.next(10)
		n.revoke(a, u)
		n.assert(a, tagOn(node, "t1", "x"))
	}},
	{"a tag before its node's era expires", nil, SnapAccept, "", 2000, func(n *vecNet) {
		a, _, node := memberNode(n, 1000)
		n.next(10)
		n.assert(a, tagOn(node, "t1", "x"))
	}},
	{"a tag after its node's era expired", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		a, _, node := memberNode(n, 100)
		n.next(200)
		n.assert(a, tagOn(node, "t1", "x"))
	}},
	{"a route on a node whose era is revoked", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		a, u, node := memberNode(n, 0)
		n.next(10)
		n.revoke(a, u)
		n.next(10)
		n.assert(a, routeOn(node, prefix4(198, 51, 100, 0, 24)))
	}},
	{"a tag on a pool whose era is revoked", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		n.next(10)
		a := n.grant(nil, "a", wide, 4, 10, farTerm)
		n.next(10)
		u := n.grant(a, "u", []Cap{{"enroll", "t1"}, {"pool", "t1"}}, 2, 10, farTerm)
		n.next(10)
		pool := n.pool(u, "p1", "t1")
		n.next(10)
		n.revoke(a, u)
		n.next(10)
		n.assert(a, tagOn(pool, "t1", "x"))
	}},
	{"a tag on an orphaned node", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		_, b, _, node := orphanNode(n)
		n.next(10)
		n.assert(b, tagOn(node, "t1", "x"))
	}},
	{"a tag on an orphaned node, the node adopted after", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		_, b, c, node := orphanNode(n)
		n.next(10)
		n.assert(b, tagOn(node, "t1", "x"))
		n.probe()
		n.next(10)
		n.adopt(c, nil, []op.FactRef{node})
	}},
	{"a tag on an orphaned node, its era adopted after by an issuer granted later", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		a, u, node := memberNode(n, 0)
		n.next(10)
		b := n.grant(nil, "b", wide, 4, 10, farTerm)
		n.revoke(nil, a)
		n.next(10)
		n.assert(b, tagOn(node, "t1", "x"))
		n.probe()
		n.next(10)
		c := n.grant(nil, "c", wide, 4, 10, farTerm)
		n.next(10)
		n.adopt(c, []op.EraRef{u.era}, nil)
	}},
	{"a tag before its node is adopted by an era granted after the tag", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, u, node := memberNode(n, 0)
		n.next(10)
		n.assert(a, tagOn(node, "t1", "x"))
		n.probe()
		n.next(10)
		n.revoke(a, u)
		n.next(10)
		d := n.grant(nil, "d", wide, 4, 10, farTerm)
		n.next(10)
		n.adopt(d, nil, []op.FactRef{node})
	}},
	{"a tag on a node after its Adopt", nil, SnapAccept, "", 0, func(n *vecNet) {
		_, b, _, node := orphanNode(n)
		n.next(10)
		n.adopt(b, nil, []op.FactRef{node})
		n.next(10)
		n.assert(b, tagOn(node, "t1", "x"))
	}},
	{"a tag before its node is orphaned and adopted", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, b, node := twoAdmins(n)
		n.next(10)
		n.assert(b, tagOn(node, "t1", "x"))
		n.probe()
		n.next(10)
		n.revoke(nil, a)
		n.next(10)
		n.adopt(b, nil, []op.FactRef{node})
	}},
	{"a tag between two Adopts of its node", nil, SnapAccept, "", 0, func(n *vecNet) {
		_, b, c, node := orphanNode(n)
		n.next(10)
		n.adopt(b, nil, []op.FactRef{node})
		n.next(10)
		n.assert(b, tagOn(node, "t1", "x"))
		n.probe()
		n.next(10)
		n.revoke(nil, b)
		n.next(10)
		n.adopt(c, nil, []op.FactRef{node})
	}},
	{"a tag after two Adopts of its node", nil, SnapAccept, "", 0, func(n *vecNet) {
		_, b, c, node := orphanNode(n)
		n.next(10)
		n.adopt(b, nil, []op.FactRef{node})
		n.next(10)
		n.revoke(nil, b)
		n.next(10)
		n.adopt(c, nil, []op.FactRef{node})
		n.next(10)
		n.assert(c, tagOn(node, "t1", "x"))
	}},
	{"a tag before its node's era is adopted by an issuer granted later", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, u, node := memberNode(n, 0)
		n.next(10)
		n.assert(a, tagOn(node, "t1", "x"))
		n.probe()
		n.next(10)
		n.revoke(nil, a)
		n.next(10)
		c := n.grant(nil, "c", wide, 4, 10, farTerm)
		n.next(10)
		n.adopt(c, []op.EraRef{u.era}, nil)
	}},
	{"a tag on a node whose era the root adopted", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, u, node := memberNode(n, 0)
		n.next(10)
		n.revoke(nil, a)
		n.next(10)
		n.adopt(nil, []op.EraRef{u.era}, nil)
		n.next(10)
		n.assert(u, tagOn(node, "t1", "x"))
	}},
	{"a node enrolled by the root", fold.ErrRight, SnapNotExpressible,
		"the root enrolls no node, so no node has the root's basis; a tag on a node whose era the root adopted covers a basis without an issuer", 0,
		func(n *vecNet) {
			n.next(10)
			k := NewEd25519("vec/rootnode")
			o := n.op(nil, nil, op.KindEnroll)
			o.Body.Enroll = op.Enroll{Node: k.Pub, WireGuard: wireGuard("vec/rootnode"), Name: []byte("rootnode"), Tags: noPaths, Owner: op.Owner{Area: Path("t1")}}
			n.push(n.sign(&o, nil, k))
		}},
	{"a tag on a pool in force", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, _ := adminWithNode(n, wide, 10)
		pool := n.pool(a, "p1", "t1")
		n.next(10)
		n.assert(a, tagOn(pool, "t1", "x"))
	}},
	{"a tag on a retired pool", fold.ErrState, SnapOpRight, "", 0, func(n *vecNet) {
		a, _ := adminWithNode(n, wide, 10)
		pool := n.pool(a, "p1", "t1")
		n.next(10)
		n.retire(a, pool)
		n.next(10)
		n.assert(a, tagOn(pool, "t1", "x"))
	}},
	{"a tag on an allow", fold.ErrState, SnapNotExpressible, "a snapshot's state attaches a tag only to a node or a pool", 0, func(n *vecNet) {
		a, _ := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, allow("t1", "t1"))
		ref := op.FactRef{Author: a.key.ID, Counter: n.counter[a.key.ID]}
		n.next(10)
		n.assert(a, tagOn(ref, "t1", "x"))
	}},
	{"a route on a pool", fold.ErrState, SnapNotExpressible, "a snapshot's state attaches a route only to a node", 0, func(n *vecNet) {
		a, _ := adminWithNode(n, wide, 10)
		pool := n.pool(a, "p1", "t1")
		n.next(10)
		n.assert(a, routeOn(pool, prefix4(198, 51, 100, 0, 24)))
	}},
	{"a tag outside the asserter's area", fold.ErrRight, SnapOpRight, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, tagOn(node, "t2", "x"))
	}},
	{"a route with its DNS server inside it", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, routeOn(node, prefix4(198, 51, 100, 0, 24), address4(198, 51, 100, 53)))
	}},
	{"a route without the route right", fold.ErrRight, SnapOpRight, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, Admin("t1"), 10)
		n.next(10)
		n.assert(a, routeOn(node, prefix4(198, 51, 100, 0, 24)))
	}},
	{"a route into the network's /48", fold.ErrReserved, SnapOpRight, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, routeOn(node, netPrefix()))
	}},
	{"a route into loopback", fold.ErrReserved, SnapOpRight, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, routeOn(node, prefix4(127, 0, 0, 0, 8)))
	}},
	{"a route with its DNS server outside it", fold.ErrDNS, SnapOpRight, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, routeOn(node, prefix4(198, 51, 100, 0, 24), address4(203, 0, 113, 53)))
	}},
	{"a route with an unroutable DNS server inside it", fold.ErrDNS, SnapOpRight, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, routeOn(node, prefix4(240, 0, 0, 0, 4), address4(240, 0, 0, 53)))
	}},
	{"an allow within the rule right", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, _ := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, allow("t1", "t1"))
	}},
	{"an allow without the rule right", fold.ErrRight, SnapOpRight, "", 0, func(n *vecNet) {
		a, _ := adminWithNode(n, wide, 10)
		n.next(10)
		n.assert(a, allow("t1", "t2"))
	}},
	{"an Assert in a revoked era", fold.ErrAuthor, SnapOpRight, "", 0, func(n *vecNet) {
		n.next(10)
		a := n.grant(nil, "a", wide, 4, 10, farTerm)
		n.next(10)
		n.revoke(nil, a)
		n.next(10)
		n.assert(a, allow("t1", "t1"))
	}},
	{"an Assert by the root", fold.ErrRight, SnapNotExpressible, "a fact needs a basis era in a snapshot's state", 0, func(n *vecNet) {
		n.next(10)
		n.grant(nil, "a", wide, 4, 10, farTerm)
		n.next(10)
		n.assert(nil, allow("t1", "t1"))
	}},
	{"an Assert without an era", fold.ErrAuthor, SnapNotExpressible,
		"a fact needs a basis era in a snapshot's state", 0, func(n *vecNet) {
			n.next(10)
			a := n.grant(nil, "a", wide, 4, 10, farTerm)
			n.next(10)
			n.assert(&subject{key: a.key}, allow("t1", "t1"))
		}},
	{"the last fact within the era's limit", nil, SnapAccept, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 2)
		n.next(10)
		n.assert(a, tagOn(node, "t1", "x"))
	}},
	{"a fact over the era's limit", fold.ErrLimit, SnapLimitNow, "", 0, func(n *vecNet) {
		a, node := adminWithNode(n, wide, 2)
		n.next(10)
		n.assert(a, tagOn(node, "t1", "x"))
		n.next(10)
		n.assert(a, tagOn(node, "t1", "y"))
	}},
	{"a fact over the limit of an era dead by the snapshot", fold.ErrLimit, SnapAccept,
		"the fold checks the limit at the operation's time; the snapshot checks only eras in force at its own time", 2 * params.Day,
		func(n *vecNet) {
			n.next(10)
			a := n.grant(nil, "a", wide, 4, 2, n.t+params.Day)
			n.next(10)
			node := n.enroll(a, "n1", "t1")
			n.next(10)
			n.assert(a, tagOn(node, "t1", "x"))
			n.next(10)
			n.assert(a, tagOn(node, "t1", "y"))
		}},
}

func AssertVectors() []Vector {
	out := make([]Vector, 0, len(assertCases))
	for _, c := range assertCases {
		n := newVecNet(0, 1, 1, 1)
		c.build(n)
		v := n.vector(c.name, c.fold, c.snap)
		v.Why = c.why
		if c.later != 0 {
			v.Later = c.later
		}
		out = append(out, v)
	}
	return out
}
