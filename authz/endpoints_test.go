package authz

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func endpointAt(ip byte, port, p2p uint16, id byte) op.Endpoint {
	return op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, ip}, Size: 4}, Port: port, P2PPort: p2p, NodeID: [20]byte{id, 19: id}}
}

func endpointSet(t testing.TB, remove []byte, add ...op.Endpoint) *op.AnchorSet {
	t.Helper()
	keys := make([]op.ValidatorKey, len(remove))
	for i, v := range remove {
		keys[i] = op.ValidatorKey{v}
	}
	rm, err := op.NewValidators(keys...)
	if err != nil {
		t.Fatal(err)
	}
	anchors := make([]op.Anchor, len(add))
	for i, e := range add {
		k, err := op.NewPubKey(1, append(make([]byte, 31), byte(100+i)))
		if err != nil {
			t.Fatal(err)
		}
		anchors[i] = op.Anchor{Validator: op.ValidatorKey{byte(100 + i)}, Freshness: k, HasEndpoint: e.Port != 0, Endpoint: e}
	}
	list, err := op.NewAnchors(anchors...)
	if err != nil {
		t.Fatal(err)
	}
	return &op.AnchorSet{Remove: rm, Add: list}
}

func TestEndpointsDistinct(t *testing.T) {
	cur := func(es ...op.Endpoint) []state.Anchor {
		out := make([]state.Anchor, len(es))
		for i, e := range es {
			out[i] = state.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Endpoint: e}
		}
		return out
	}
	a := endpointAt(1, 443, 26656, 1)
	v6 := op.Endpoint{Addr: op.Address{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 1}, Size: 16}, Port: 443, P2PPort: 26656, NodeID: [20]byte{9, 19: 9}}
	for _, c := range []struct {
		name   string
		cur    []state.Anchor
		remove []byte
		add    []op.Endpoint
		ok     bool
	}{
		{"nothing", nil, nil, nil, true},
		{"anchors without addresses", cur(op.Endpoint{}, op.Endpoint{}), nil, []op.Endpoint{{}, {}}, true},
		{"two added at two IPs with the same ports", nil, nil, []op.Endpoint{a, endpointAt(2, 443, 26656, 2)}, true},
		{"two added at an IPv4 and an IPv6 address", nil, nil, []op.Endpoint{a, v6}, true},
		{"two added at one IP with four different ports", nil, nil, []op.Endpoint{a, endpointAt(1, 444, 26657, 2)}, false},
		{"two added at one service address", nil, nil, []op.Endpoint{a, endpointAt(1, 443, 26657, 2)}, false},
		{"two added at one p2p address", nil, nil, []op.Endpoint{a, endpointAt(1, 444, 26656, 2)}, false},
		{"a service port that is the other's p2p port", nil, nil, []op.Endpoint{a, endpointAt(1, 26656, 443, 2)}, false},
		{"one node ID at two addresses", nil, nil, []op.Endpoint{a, endpointAt(2, 444, 26657, 1)}, false},
		{"three added, the last two at one IP", nil, nil, []op.Endpoint{a, endpointAt(2, 443, 26656, 2), endpointAt(2, 1000, 1001, 3)}, false},
		{"three added, the last two with one node ID", nil, nil, []op.Endpoint{a, endpointAt(2, 443, 26656, 2), endpointAt(3, 443, 26656, 2)}, false},
		{"an added anchor at a kept anchor's IP with other ports", cur(a), nil, []op.Endpoint{endpointAt(1, 1000, 1001, 2)}, false},
		{"an added anchor at a kept anchor's service address", cur(a), nil, []op.Endpoint{endpointAt(1, 443, 26657, 2)}, false},
		{"an added anchor with a kept anchor's node ID", cur(a), nil, []op.Endpoint{endpointAt(2, 443, 26656, 1)}, false},
		{"an added anchor at another IP with a kept anchor's ports", cur(a), nil, []op.Endpoint{endpointAt(2, 443, 26656, 2)}, true},
		{"an added anchor beside a kept one without an address", cur(op.Endpoint{}), nil, []op.Endpoint{a}, true},
		{"a kept anchor with a zero node ID beside a kept one without an address", cur(op.Endpoint{}, endpointAt(1, 443, 26656, 0)), nil, nil, true},
		{"an added anchor at a removed anchor's endpoint", cur(a), []byte{1}, []op.Endpoint{a}, true},
		{"an added anchor at a removed anchor's endpoint, the other kept", cur(endpointAt(2, 443, 26656, 2), a), []byte{2}, []op.Endpoint{a}, true},
		{"two kept anchors at one IP", cur(a, endpointAt(1, 1000, 1001, 2)), nil, nil, false},
		{"two kept anchors with one node ID", cur(a, endpointAt(2, 443, 26656, 1)), nil, nil, false},
		{"two kept anchors at one IP, the second removed", cur(a, endpointAt(1, 1000, 1001, 2)), []byte{2}, nil, true},
		{"two kept anchors at one IP, the first removed", cur(a, endpointAt(1, 1000, 1001, 2)), []byte{1}, nil, true},
	} {
		if got := EndpointsDistinct(c.cur, endpointSet(t, c.remove, c.add...)); got != c.ok {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestEndpointsDistinctAllocs(t *testing.T) {
	cur := []state.Anchor{{Validator: op.ValidatorKey{1}, Endpoint: endpointAt(1, 443, 26656, 1)}, {Validator: op.ValidatorKey{2}, Endpoint: endpointAt(2, 443, 26656, 2)}}
	b := endpointSet(t, []byte{2}, endpointAt(3, 443, 26656, 3), endpointAt(4, 443, 26656, 4))
	if n := testing.AllocsPerRun(100, func() { EndpointsDistinct(cur, b) }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}
