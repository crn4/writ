package fold

import (
	"testing"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
)

func endpoint(a, b, c, d byte, port uint16) op.Endpoint {
	return op.Endpoint{Addr: op.Address{Addr: [16]byte{a, b, c, d}, Size: 4}, Port: port, P2PPort: port + 1, NodeID: [20]byte{a, b, c, d, byte(port >> 8), byte(port)}}
}

func (n *net) anchorSet(remove []byte, add ...op.Anchor) error {
	var signers []string
	for _, a := range add {
		signers = append(signers, n.holder(a.Freshness.Bytes))
	}
	rm := make([]op.ValidatorKey, len(remove))
	for i, v := range remove {
		rm[i] = op.ValidatorKey{v}
	}
	return n.send(call{author: "root", kind: op.KindAnchorSet, sign: signers, body: func(b *op.Body) {
		b.AnchorSet = op.AnchorSet{Remove: must(op.NewValidators(rm...)), Add: must(op.NewAnchors(add...))}
	}})
}

func (n *net) newAnchor(v byte, ep op.Endpoint) op.Anchor {
	return op.Anchor{Validator: op.ValidatorKey{v}, Freshness: n.pub("new-anchor-" + string(rune('a'+v))), HasEndpoint: true, Endpoint: ep}
}

func rules1Net(t *testing.T, anchors int) *net {
	n := newNetAnchors(t, anchors)
	n.f.known = 1
	T := n.now + 10
	n.ok2(upgrade("root", "", 1, T))
	n.now = T
	n.newBlock()
	return n
}

func TestAnchorSetUnderRules1(t *testing.T) {
	n := rules1Net(t, 1)
	ep := endpoint(203, 0, 113, 7, 26662)
	if err := n.anchorSet(nil, op.Anchor{Validator: op.ValidatorKey{9}, Freshness: n.pub("no-address")}); err != ErrState {
		t.Fatalf("an anchor without an address: %v", err)
	}
	if err := n.anchorSet(nil, n.newAnchor(9, endpoint(127, 0, 0, 1, 26662))); err != ErrReserved {
		t.Fatalf("a loopback address: %v", err)
	}
	if err := n.anchorSet(nil, n.newAnchor(9, ep)); err != nil {
		t.Fatalf("1 → 2: %v", err)
	}
	c := n.s.Control()
	if len(c.Anchors) != 2 || c.Anchors[1].Endpoint != ep || c.Anchors[1].Since != n.now {
		t.Fatalf("anchors after 1 → 2: %+v", c.Anchors)
	}
	if err := n.anchorSet(nil, n.newAnchor(10, endpoint(203, 0, 113, 8, 26662))); err != ErrState {
		t.Fatalf("a second AnchorSet in one block: %v", err)
	}
	n.newBlock()
	if err := n.anchorSet(nil, n.newAnchor(10, ep)); err != ErrTaken {
		t.Fatalf("an endpoint already in the set: %v", err)
	}
	if err := n.anchorSet([]byte{1}); err != ErrState {
		t.Fatalf("removing the genesis anchor while the other is young: %v", err)
	}
	n.now += authz.AnchorTenure
	n.newBlock()
	if err := n.anchorSet([]byte{9}, n.newAnchor(11, ep)); err != nil {
		t.Fatalf("replacing an anchor at its endpoint: %v", err)
	}
	n.newBlock()
	if err := n.anchorSet([]byte{1}); err != ErrState {
		t.Fatalf("removing the genesis anchor while the replacement is young: %v", err)
	}
	n.now += authz.AnchorTenure
	n.newBlock()
	if err := n.anchorSet([]byte{1}); err != nil {
		t.Fatalf("removing the genesis anchor after 30 days: %v", err)
	}
	n.newBlock()
	if err := n.anchorSet([]byte{11}); err != ErrState {
		t.Fatalf("removing the last anchor: %v", err)
	}
}

func TestAnchorSetUnderRules1AtFour(t *testing.T) {
	n := rules1Net(t, 4)
	if err := n.anchorSet([]byte{1}, n.newAnchor(9, endpoint(203, 0, 113, 7, 443))); err != ErrState {
		t.Fatalf("two changes on 4: %v", err)
	}
	if err := n.anchorSet(nil, n.newAnchor(9, endpoint(203, 0, 113, 7, 443))); err != nil {
		t.Fatalf("4 → 5: %v", err)
	}
	n.newBlock()
	if err := n.anchorSet([]byte{9}); err != nil {
		t.Fatalf("5 → 4: %v", err)
	}
}

func TestAnchorSet1EndpointClashes(t *testing.T) {
	ep := endpoint(203, 0, 113, 7, 26662)
	with := func(port, p2p uint16, id byte) op.Endpoint {
		e := ep
		e.Port, e.P2PPort, e.NodeID = port, p2p, [20]byte{id}
		return e
	}
	other := func(port, p2p uint16, id byte) op.Endpoint {
		e := with(port, p2p, id)
		e.Addr.Addr[3] = 8
		return e
	}
	for _, c := range []struct {
		name   string
		remove []byte
		add    []op.Endpoint
		want   error
	}{
		{"another IP with the kept anchor's ports", nil, []op.Endpoint{other(ep.Port, ep.P2PPort, 1)}, nil},
		{"the kept anchor's IP with four other ports", nil, []op.Endpoint{with(443, 444, 1)}, ErrTaken},
		{"the kept anchor's service address", nil, []op.Endpoint{with(26662, 444, 1)}, ErrTaken},
		{"the kept anchor's p2p address", nil, []op.Endpoint{with(443, 26663, 1)}, ErrTaken},
		{"a service port that is the kept anchor's p2p port", nil, []op.Endpoint{with(26663, 444, 1)}, ErrTaken},
		{"the kept anchor's node ID at another IP", nil, []op.Endpoint{func() op.Endpoint { e := endpoint(203, 0, 113, 8, 26662); e.NodeID = ep.NodeID; return e }()}, ErrTaken},
		{"two added with one node ID", nil, []op.Endpoint{other(443, 444, 1), func() op.Endpoint { e := endpoint(203, 0, 113, 9, 26662); e.NodeID = [20]byte{1}; return e }()}, ErrTaken},
		{"two added at one IP with other ports", nil, []op.Endpoint{other(443, 444, 1), other(445, 446, 2)}, ErrTaken},
		{"the removed anchor's whole endpoint", []byte{9}, []op.Endpoint{ep}, nil},
		{"the removed anchor's IP with other ports", []byte{9}, []op.Endpoint{with(443, 444, 1)}, nil},
	} {
		n := rules1Net(t, 1)
		if err := n.anchorSet(nil, n.newAnchor(9, ep)); err != nil {
			t.Fatal(err)
		}
		n.newBlock()
		var adds []op.Anchor
		for i, e := range c.add {
			adds = append(adds, n.newAnchor(byte(20+i), e))
		}
		if err := n.anchorSet(c.remove, adds...); err != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
