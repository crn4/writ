package snapshot

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

type addAnchor struct {
	v  byte
	ep op.Endpoint
}

func (n *ctlNet) anchorSetOp(remove []byte, adds []addAnchor) []byte {
	rm := make([]op.ValidatorKey, len(remove))
	for i, v := range remove {
		rm[i] = op.ValidatorKey{v}
	}
	var anchors []op.Anchor
	keys := map[string]*opgen.Key{}
	for _, a := range adds {
		n.fresh++
		f := opgen.NewEd25519(fmt.Sprintf("ctl/new%d", n.fresh))
		keys[string(f.Pub.Bytes)] = f
		anchors = append(anchors, op.Anchor{Validator: op.ValidatorKey{a.v}, Freshness: f.Pub, HasEndpoint: true, Endpoint: a.ep})
	}
	list := mustA(op.NewAnchors(anchors...))
	var cos []*opgen.Key
	for c := list.Cursor(); c.Next(); {
		cos = append(cos, keys[string(c.Anchor().Freshness.Bytes)])
	}
	o := n.op(op.KindAnchorSet)
	o.Body.AnchorSet = op.AnchorSet{Remove: mustV(op.NewValidators(rm...)), Add: list}
	return n.sign(&o, n.quorum(), cos...)
}

func TestAnchorSet1TimelineEndpointCases(t *testing.T) {
	p := DefaultParams()
	n := rules1CtlNet(t)
	ep := op2(203, 0, 113, 7)
	n.commit(n.anchorSetOp([]byte{1}, nil))
	n.next()
	n.commit(n.anchorSetOp([]byte{2}, nil))
	n.next()
	n.commit(n.anchorSetOp(nil, []addAnchor{{9, ep}}))
	n.next()
	n.commit(n.anchorSetOp([]byte{9}, []addAnchor{{11, ep}}))
	n.next()
	n.commit(n.grant(n.quorum(), "b"))
	s := honestSnap(t, n.after(), &p)
	mustVerify(t, s.b, &s.trust, &p)
	var inNet op.Address
	prm := params.Default()
	copy(inNet.Addr[:], prm.NetworkPrefix[:])
	inNet.Size, inNet.Addr[15] = 16, 1
	for _, tc := range []struct {
		name string
		tx   func() []byte
	}{
		{"two added at one address", func() []byte {
			return n.anchorSetOp(nil, []addAnchor{{12, op2(203, 0, 113, 8)}, {13, op2(203, 0, 113, 8)}})
		}},
		{"an address in the network's /48", func() []byte {
			return n.anchorSetOp(nil, []addAnchor{{12, op.Endpoint{Addr: inNet, Port: 443, P2PPort: 444, NodeID: [20]byte{1}}}})
		}},
		{"a kept anchor's node ID", func() []byte {
			return n.anchorSetOp(nil, []addAnchor{{12, withNodeID(op2(203, 0, 113, 8), ep.NodeID)}})
		}},
		{"a kept anchor's IP with other ports", func() []byte { return n.anchorSetOp(nil, []addAnchor{{12, withPorts(ep, 1000, 1001, 12)}}) }},
		{"two added at one IP with other ports", func() []byte {
			return n.anchorSetOp(nil, []addAnchor{{12, withPorts(op2(203, 0, 113, 8), 1000, 1001, 12)}, {13, withPorts(op2(203, 0, 113, 8), 1002, 1003, 13)}})
		}},
		{"a kept anchor's p2p address", func() []byte { return n.anchorSetOp(nil, []addAnchor{{12, withPorts(ep, 1000, ep.P2PPort, 12)}}) }},
		{"a service port that is a kept anchor's p2p port", func() []byte { return n.anchorSetOp(nil, []addAnchor{{12, withPorts(ep, ep.P2PPort, 1000, 12)}}) }},
		{"a p2p port that is a kept anchor's service port", func() []byte { return n.anchorSetOp(nil, []addAnchor{{12, withPorts(ep, 1000, ep.Port, 12)}}) }},
		{"two added with one node ID", func() []byte {
			return n.anchorSetOp(nil, []addAnchor{{12, op2(203, 0, 113, 8)}, {13, withNodeID(op2(203, 0, 113, 9), op2(203, 0, 113, 8).NodeID)}})
		}},
		{"two added at one p2p address", func() []byte {
			return n.anchorSetOp(nil, []addAnchor{{12, withPorts(op2(203, 0, 113, 8), 1000, 26656, 12)}, {13, withPorts(op2(203, 0, 113, 8), 1001, 26656, 13)}})
		}},
	} {
		b, tr := s.reseal(t, &p, func(ctl *Control, _ [][]byte, _ *Head) {
			ctl.Ops = append(ctl.Ops, Entry{Height: n.height, Time: n.tm, Tx: tc.tx()})
		})
		if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrTimeline) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestAnchorSet1TimelineMatchesFoldV1(t *testing.T) {
	p := DefaultParams()
	pool := []op.Endpoint{op2(203, 0, 113, 1), op2(203, 0, 113, 2), op2(203, 0, 113, 3), op2(203, 0, 113, 4), op2(203, 0, 113, 5)}
	total, refused, regens := 0, 0, 0
	for seed := range 40 {
		rng := rand.New(rand.NewPCG(uint64(seed), 7))
		n := rules1CtlNet(t)
		nextV := byte(20)
		for range 30 {
			n.height++
			switch rng.IntN(4) {
			case 0:
				n.tm += 1 + uint64(rng.IntN(20))
			case 1:
				n.tm += uint64(rng.IntN(86400 * 40))
			case 2:
				n.tm += authz.AnchorTenure
			default:
				n.tm += uint64(rng.IntN(86400 * 5))
			}
			if rng.IntN(12) == 0 {
				n.regen(n.st.Version(n.tm), n.quorum())
				n.chain.Implements(2)
				regens++
				continue
			}
			cur := n.st.Control().Anchors
			var txs [][]byte
			for range 1 + rng.IntN(2) {
				var rm []byte
				for _, a := range cur {
					if rng.IntN(3) == 0 {
						rm = append(rm, a.Validator[0])
					}
				}
				var adds []addAnchor
				for range rng.IntN(3) {
					adds = append(adds, addAnchor{nextV, pool[rng.IntN(len(pool))]})
					nextV++
				}
				if len(rm)+len(adds) == 0 {
					adds = append(adds, addAnchor{nextV, pool[rng.IntN(len(pool))]})
					nextV++
				}
				txs = append(txs, n.anchorSetOp(rm, adds))
			}
			errs := make([]error, len(txs))
			if _, err := n.chain.Replay(txs, n.tm, errs); err != nil {
				t.Fatal(err)
			}
			for i, err := range errs {
				if err == nil {
					n.src = append(n.src, Entry{Height: n.height, Time: n.tm, Tx: txs[i]})
					total++
				} else {
					refused++
				}
			}
			n.counter = n.st.Control().RootCounter
		}
		n.next()
		n.commit(n.grant(n.quorum(), "z"))
		s := honestSnap(t, n.after(), &p)
		c := mustVerify(t, s.b, &s.trust, &p).State.Control()
		if !slices.Equal(c.Anchors, n.st.Control().Anchors) {
			t.Fatalf("seed %d: anchors differ", seed)
		}
	}
	t.Logf("applied %d, refused %d, regenesis %d", total, refused, regens)
	if total == 0 || refused == 0 || regens == 0 {
		t.Errorf("the generator no longer reaches every outcome: applied %d, refused %d, regenesis %d", total, refused, regens)
	}
}

func TestAnchorSet1TimelineVerdictMatchesFold(t *testing.T) {
	verdictOf(t, false)
}

func TestAnchorSet1TimelineVerdictDupValidators(t *testing.T) {
	verdictOf(t, true)
}

func verdictOf(t *testing.T, dupValidators bool) {
	p := DefaultParams()
	pool := []op.Endpoint{op2(203, 0, 113, 1), op2(203, 0, 113, 2), op2(203, 0, 113, 3), op2(203, 0, 113, 4), op2(127, 0, 0, 1),
		withPorts(op2(203, 0, 113, 1), 26656, 26662, 31), withPorts(op2(203, 0, 113, 1), 1000, 26656, 32), withPorts(op2(203, 0, 113, 1), 1000, 1001, 33),
		withNodeID(op2(203, 0, 113, 9), op2(203, 0, 113, 2).NodeID)}
	kinds, hits := map[string]int{}, map[error]int{}
	for seed := range 25 {
		rng := rand.New(rand.NewPCG(uint64(seed), 11))
		n := rules1CtlNet(t)
		nextV := byte(20)
		for range 25 {
			n.height++
			switch rng.IntN(4) {
			case 0:
				n.tm += 1 + uint64(rng.IntN(20))
			case 1:
				n.tm += uint64(rng.IntN(86400 * 40))
			case 2:
				n.tm += authz.AnchorTenure
			default:
				n.tm += uint64(rng.IntN(86400 * 5))
			}
			if rng.IntN(15) == 0 {
				n.regen(n.st.Version(n.tm), n.quorum())
				n.chain.Implements(2)
				continue
			}
			cur := n.st.Control().Anchors
			var rm []byte
			for _, a := range cur {
				if rng.IntN(3) == 0 {
					rm = append(rm, a.Validator[0])
				}
			}
			if rng.IntN(10) == 0 {
				rm = append(rm, 200)
			}
			var adds []addAnchor
			for range rng.IntN(3) {
				v := nextV
				if rng.IntN(10) == 0 && len(cur) > 0 {
					v = cur[rng.IntN(len(cur))].Validator[0]
				}
				if dupValidators && len(adds) > 0 && rng.IntN(3) == 0 {
					v = adds[0].v
				}
				adds = append(adds, addAnchor{v, pool[rng.IntN(len(pool))]})
				nextV++
			}
			if len(rm)+len(adds) == 0 {
				adds = append(adds, addAnchor{nextV, pool[rng.IntN(len(pool))]})
				nextV++
			}
			slices.Sort(rm)
			rm = slices.Compact(rm)
			tx := n.anchorSetOp(rm, adds)
			s := honestSnap(t, n.input(n.height+1, n.tm+10), &p)
			mustVerify(t, s.b, &s.trust, &p)
			b, tr := s.reseal(t, &p, func(ctl *Control, _ [][]byte, _ *Head) {
				ctl.Ops = append(ctl.Ops, Entry{Height: n.height, Time: n.tm, Tx: tx})
			})
			_, verr := Verify(b, &tr, &p)
			timeline := !errors.Is(verr, ErrTimeline)
			errs := make([]error, 1)
			if _, err := n.chain.Replay([][]byte{tx}, n.tm, errs); err != nil {
				t.Fatal(err)
			}
			if errs[0] == nil {
				n.src = append(n.src, Entry{Height: n.height, Time: n.tm, Tx: tx})
			}
			short := "accepted"
			if errors.Is(verr, ErrTimeline) {
				short = "ErrTimeline"
			} else if errors.Is(verr, ErrOpKey) {
				short = "ErrOpKey (passed the rule checks)"
			} else if errors.Is(verr, ErrControlEnd) {
				short = "ErrControlEnd (passed the rule checks)"
			} else if verr != nil {
				short = verr.Error()
			}
			kinds[fmt.Sprintf("fold %v / timeline %s", errs[0], short)]++
			hits[errs[0]]++
			if timeline != (errs[0] == nil) {
				t.Errorf("seed %d: fold %v, timeline %v (rm %v adds %v, set %+v)", seed, errs[0], verr, rm, adds, cur)
			}
			n.counter = n.st.Control().RootCounter
		}
	}
	for k, v := range kinds {
		t.Logf("%5d %s", v, k)
	}
	for _, want := range []error{nil, fold.ErrState, fold.ErrRef, fold.ErrTaken, fold.ErrReserved} {
		if hits[want] == 0 {
			t.Errorf("no AnchorSet the fold answers %v: the generator no longer reaches this verdict", want)
		}
	}
}

func TestAnchorSet1TimelineDupValidatorV0(t *testing.T) {
	p := DefaultParams()
	n := newCtlNet(t, 1, 1)
	n.next()
	n.commit(n.grant(n.quorum(), "a"))
	for v := byte(20); v < 23; v++ {
		n.next()
		n.commit(n.anchorSet(n.quorum(), v))
	}
	n.next()
	f1, f2 := opgen.NewEd25519("ctl/dup1"), opgen.NewEd25519("ctl/dup2")
	o := n.op(op.KindAnchorSet)
	list := mustA(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{9}, Freshness: f1.Pub}, op.Anchor{Validator: op.ValidatorKey{9}, Freshness: f2.Pub}))
	var cos []*opgen.Key
	for c := list.Cursor(); c.Next(); {
		if string(c.Anchor().Freshness.Bytes) == string(f1.Pub.Bytes) {
			cos = append(cos, f1)
		} else {
			cos = append(cos, f2)
		}
	}
	o.Body.AnchorSet = op.AnchorSet{Remove: mustV(op.NewValidators()), Add: list}
	tx := n.sign(&o, n.quorum(), cos...)
	errs := make([]error, 1)
	s := honestSnap(t, n.input(n.height+1, n.tm+10), &p)
	b, tr := s.reseal(t, &p, func(ctl *Control, _ [][]byte, _ *Head) {
		ctl.Ops = append(ctl.Ops, Entry{Height: n.height, Time: n.tm, Tx: tx})
	})
	_, verr := Verify(b, &tr, &p)
	if _, err := n.chain.Replay([][]byte{tx}, n.tm, errs); err != nil {
		t.Fatal(err)
	}
	if errs[0] != fold.ErrTaken || !errors.Is(verr, ErrTimeline) {
		t.Fatalf("two added anchors with one validator under rules 0: fold %v, timeline %v", errs[0], verr)
	}
}

func TestManifestRefusesAZeroNodeID(t *testing.T) {
	p := DefaultParams()
	m := loadFixture(t, 40).file(t, &p).Manifest
	e := withNodeID(op2(203, 0, 113, 7), [20]byte{0xab, 19: 0xcd})
	k := opgen.NewEd25519("manifest/addressed")
	m.AnchorsPrev = mustA(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{9}, Freshness: k.Pub, HasEndpoint: true, Endpoint: e}))
	b := m.Append(nil)
	if _, err := DecodeManifest(b, &p); err != nil {
		t.Fatalf("a manifest with an addressed anchor: %v", err)
	}
	zero := bytes.Replace(b, e.NodeID[:], make([]byte, len(e.NodeID)), 1)
	if bytes.Equal(zero, b) {
		t.Fatal("the node ID is not in the manifest")
	}
	if _, err := DecodeManifest(zero, &p); !errors.Is(err, ErrManifest) {
		t.Fatalf("a manifest with a zero node ID: %v", err)
	}
}

func withNodeID(e op.Endpoint, id [20]byte) op.Endpoint {
	e.NodeID = id
	return e
}

func withPorts(e op.Endpoint, port, p2p uint16, id byte) op.Endpoint {
	e.Port, e.P2PPort, e.NodeID = port, p2p, [20]byte{id, 19: id}
	return e
}

func TestAnchorSet1TimelineAcceptsTheSamePortsAtAnotherIP(t *testing.T) {
	p := DefaultParams()
	n := rules1CtlNet(t)
	ep, next := op2(203, 0, 113, 7), op2(203, 0, 113, 8)
	n.commit(n.anchorSetOp(nil, []addAnchor{{9, ep}}))
	n.next()
	n.commit(n.anchorSetOp(nil, []addAnchor{{10, next}}))
	n.next()
	n.commit(n.grant(n.quorum(), "b"))
	s := honestSnap(t, n.after(), &p)
	c := mustVerify(t, s.b, &s.trust, &p).State.Control()
	if next.Port != ep.Port || next.P2PPort != ep.P2PPort || !slices.Equal(c.Anchors, n.st.Control().Anchors) || c.Anchors[len(c.Anchors)-1].Endpoint != next {
		t.Fatalf("anchors %+v", c.Anchors)
	}
}
