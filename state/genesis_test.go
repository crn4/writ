package state_test

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

func genesisAnchor(n byte, ep *op.Endpoint) op.Anchor {
	a := op.Anchor{Validator: op.ValidatorKey{n}, Freshness: pub(string(rune('a' + n)))}
	if ep != nil {
		a.HasEndpoint, a.Endpoint = true, *ep
	}
	return a
}

func endpointAt(ip [4]byte, node byte) op.Endpoint {
	e := testEndpoint
	copy(e.Addr.Addr[:4], ip[:])
	e.NodeID = [20]byte{node, 19: node}
	return e
}

func TestGenesisAnchorEndpoints(t *testing.T) {
	p := params.Default()
	p.NetworkPrefix = params.ULA{0xfd, 1, 2, 3, 4, 5}
	inside := endpointAt([4]byte{}, 9)
	inside.Addr = op.Address{Addr: [16]byte{0xfd, 1, 2, 3, 4, 5, 15: 1}, Size: 16}
	e1, e2 := endpointAt([4]byte{203, 0, 113, 7}, 1), endpointAt([4]byte{198, 51, 100, 8}, 2)
	sameIP, sameNode := endpointAt([4]byte{203, 0, 113, 7}, 3), endpointAt([4]byte{192, 0, 2, 9}, 1)
	loop, unspecified := endpointAt([4]byte{127, 0, 0, 1}, 4), endpointAt([4]byte{0, 0, 0, 0}, 5)
	third := endpointAt([4]byte{192, 0, 2, 33}, 7)
	ipOfFirst, nodeOfFirst := endpointAt([4]byte{203, 0, 113, 7}, 8), endpointAt([4]byte{192, 0, 2, 44}, 1)
	noSize, mapped, tail := e2, e2, e2
	noSize.Addr = op.Address{}
	mapped.Addr = op.Address{Addr: [16]byte{10: 0xff, 11: 0xff, 12: 203, 13: 0, 14: 113, 15: 9}, Size: 16}
	tail.Addr.Addr[7] = 9
	noPort, samePorts, noNode := e2, e2, e2
	noPort.Port = 0
	samePorts.P2PPort = samePorts.Port
	noNode.NodeID = [20]byte{}
	cases := []struct {
		name    string
		version uint64
		anchors []op.Anchor
		ok      bool
	}{
		{"rules 0 without endpoints", 0, []op.Anchor{genesisAnchor(1, nil), genesisAnchor(2, nil)}, true},
		{"rules 1 with endpoints", 1, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, &e2)}, true},
		{"rules 2 with endpoints", 2, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, &e2)}, true},
		{"rules 2 with an anchor without endpoint", 2, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, nil)}, false},
		{"rules 0 with an endpoint", 0, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, nil)}, false},
		{"rules 1 with an anchor without endpoint", 1, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, nil)}, false},
		{"rules 1 one anchor without endpoint", 1, []op.Anchor{genesisAnchor(1, nil)}, false},
		{"two anchors on one IP", 1, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, &sameIP)}, false},
		{"two anchors with one node ID", 1, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, &sameNode)}, false},
		{"a loopback address", 1, []op.Anchor{genesisAnchor(1, &loop)}, false},
		{"an unspecified address", 1, []op.Anchor{genesisAnchor(1, &unspecified)}, false},
		{"an address inside the network prefix", 1, []op.Anchor{genesisAnchor(1, &inside)}, false},
		{"no service port", 1, []op.Anchor{genesisAnchor(1, &noPort)}, false},
		{"one port for service and p2p", 1, []op.Anchor{genesisAnchor(1, &samePorts)}, false},
		{"no node ID", 1, []op.Anchor{genesisAnchor(1, &noNode)}, false},
		{"the first and the third on one IP", 1, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, &third), genesisAnchor(3, &ipOfFirst)}, false},
		{"the first and the third with one node ID", 1, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, &third), genesisAnchor(3, &nodeOfFirst)}, false},
		{"the first and the third with one validator", 1, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, &third), {Validator: op.ValidatorKey{1}, Freshness: pub("third"), HasEndpoint: true, Endpoint: e2}}, false},
		{"three anchors apart", 1, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, &third), genesisAnchor(3, &e2)}, true},
		{"an address of no size", 1, []op.Anchor{genesisAnchor(1, &noSize)}, false},
		{"an IPv4 address mapped into IPv6", 1, []op.Anchor{genesisAnchor(1, &mapped)}, false},
		{"an IPv4 address with bytes after it", 1, []op.Anchor{genesisAnchor(1, &e1), genesisAnchor(2, &tail)}, false},
		{"one validator twice", 1, []op.Anchor{genesisAnchor(1, &e1), {Validator: op.ValidatorKey{1}, Freshness: pub("other"), HasEndpoint: true, Endpoint: e2}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s, err := state.New(&state.Genesis{ChainID: []byte("writ-test"), AppVersion: c.version, Params: p, RootKeys: []op.PubKey{pub("root")}, Threshold: 1, Anchors: c.anchors})
			if (err == nil) != c.ok {
				t.Fatalf("state.New: %v, want ok %v", err, c.ok)
			}
			if !c.ok {
				return
			}
			got := s.Control()
			if got.AppVersion != c.version || len(got.Anchors) != len(c.anchors) {
				t.Fatalf("control %+v", got)
			}
			for i, a := range got.Anchors {
				if a.Validator != c.anchors[i].Validator || a.Endpoint != c.anchors[i].Endpoint || a.Since != 0 {
					t.Fatalf("anchor %d: %+v, want %+v since 0", i, a, c.anchors[i])
				}
			}
		})
	}
}

func TestGenesisEndpointsInTheHash(t *testing.T) {
	e1, e2 := endpointAt([4]byte{203, 0, 113, 7}, 1), endpointAt([4]byte{198, 51, 100, 8}, 2)
	hash := func(v uint64, anchors ...op.Anchor) [32]byte {
		s, err := state.New(&state.Genesis{ChainID: []byte("writ-test"), AppVersion: v, Params: params.Default(), RootKeys: []op.PubKey{pub("root")}, Threshold: 1, Anchors: anchors})
		if err != nil {
			t.Fatal(err)
		}
		return s.Commit()
	}
	plain := hash(0, genesisAnchor(1, nil), genesisAnchor(2, nil))
	with := hash(1, genesisAnchor(1, &e1), genesisAnchor(2, &e2))
	moved := hash(1, genesisAnchor(1, &e2), genesisAnchor(2, &e1))
	if plain == with || with == moved {
		t.Fatal("the endpoints of the genesis anchors are not in the state hash")
	}
}

func TestRootThreshold(t *testing.T) {
	cases := []struct {
		threshold uint8
		keys      int
		want      bool
	}{{1, 1, true}, {1, 2, false}, {2, 3, true}, {2, 4, false}, {3, 4, true}, {0, 0, false}}
	for _, tc := range cases {
		if got := state.RootThreshold(tc.threshold, tc.keys); got != tc.want {
			t.Errorf("%d of %d: got %v, want %v", tc.threshold, tc.keys, got, tc.want)
		}
	}
}
