package regen

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

func TestAnchorSet1RecordKeptAddressedAnchor(t *testing.T) {
	nk := key(t, "addressed anchor kept")
	added := op.Anchor{Validator: op.ValidatorKey{9}, Freshness: pub(&nk), HasEndpoint: true, Endpoint: ep(7)}
	for _, c := range []struct {
		name string
		kept func() op.Anchor
		want error
	}{
		{"keeps its address", func() op.Anchor { return added }, nil},
		{"drops its address", func() op.Anchor { a := added; a.HasEndpoint, a.Endpoint = false, op.Endpoint{}; return a }, ErrAnchors},
		{"moves", func() op.Anchor { a := added; a.Endpoint = ep(8); return a }, ErrAnchors},
		{"moves its p2p port", func() op.Anchor { a := added; a.Endpoint.P2PPort++; return a }, ErrAnchors},
		{"changes its node ID", func() op.Anchor { a := added; a.Endpoint.NodeID[0]++; return a }, ErrAnchors},
	} {
		n := newNet(t, 3, 2)
		n.s.SetUpgrade(n.g.Time, 1, n.timeH)
		rm, _ := op.NewValidators()
		add, _ := op.NewAnchors(added)
		n.s.SetAnchors(&rm, &add, n.timeH)
		n.s.Commit()
		r := n.record(t, n.anchors[0], c.kept())
		r.AppVersion = 1
		for _, i := range []uint8{0, 1} {
			if err := r.Sign(&n.roots[i], i, rand.Reader); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.Verify(n.s, n.timeH); !errors.Is(err, c.want) && err != c.want {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}

func TestAnchorSet1RecordNetworkAddress(t *testing.T) {
	n := newNet(t, 3, 2)
	n.s.SetUpgrade(n.g.Time, 1, n.timeH)
	n.s.Commit()
	nk := key(t, "network addressed")
	var a op.Address
	p := n.s.Params().NetworkPrefix
	copy(a.Addr[:], p[:])
	a.Size, a.Addr[15] = 16, 1
	r := n.record(t, n.anchors[0], op.Anchor{Validator: op.ValidatorKey{9}, Freshness: pub(&nk), HasEndpoint: true, Endpoint: op.Endpoint{Addr: a, Port: 443, P2PPort: 444, NodeID: [20]byte{1}}})
	r.AppVersion = 1
	for _, i := range []uint8{0, 1} {
		if err := r.Sign(&n.roots[i], i, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Verify(n.s, n.timeH); !errors.Is(err, ErrAnchors) {
		t.Fatalf("an address in the network's /48: %v", err)
	}
}

func TestAnchorSet1RecordRefusesAZeroNodeID(t *testing.T) {
	n := newNet(t, 3, 2)
	nk := key(t, "zero node ID")
	e := ep(7)
	b := n.record(t, n.anchors[0], op.Anchor{Validator: op.ValidatorKey{9}, Freshness: pub(&nk), HasEndpoint: true, Endpoint: e}).Append(nil)
	lim := params.Default().Limits
	if _, err := Decode(b, &lim); err != nil {
		t.Fatalf("a record with an addressed anchor: %v", err)
	}
	zero := bytes.Replace(b, e.NodeID[:], make([]byte, len(e.NodeID)), 1)
	if bytes.Equal(zero, b) {
		t.Fatal("the node ID is not in the record")
	}
	if _, err := Decode(zero, &lim); err == nil {
		t.Fatal("a record with a zero node ID decoded")
	}
}

func ep(last byte) op.Endpoint {
	return op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, last}, Size: 4}, Port: 26662, P2PPort: 26656, NodeID: [20]byte{last, 19: last}}
}
