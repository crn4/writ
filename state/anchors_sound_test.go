package state_test

import (
	"errors"
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func soundAnchor(v byte, fresh string, ip byte, node byte) op.Anchor {
	a := op.Anchor{Validator: op.ValidatorKey{v}, Freshness: pub(fresh)}
	if ip != 0 {
		a.HasEndpoint = true
		a.Endpoint = op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, ip}, Size: 4}, Port: 26656, P2PPort: 26657, NodeID: [20]byte{node}}
	}
	return a
}

func TestLoaderChecksTheAnchors(t *testing.T) {
	for _, c := range []struct {
		name    string
		version uint64
		pending bool
		anchors []op.Anchor
		ok      bool
	}{
		{"one anchor without an address", 0, false, []op.Anchor{soundAnchor(1, "f1", 0, 0)}, true},
		{"no anchor", 1, false, nil, false},
		{"one validator twice", 0, false, []op.Anchor{soundAnchor(1, "f1", 0, 0), soundAnchor(1, "f2", 0, 0)}, false},
		{"one freshness key twice", 0, false, []op.Anchor{soundAnchor(1, "f1", 0, 0), soundAnchor(2, "f1", 0, 0)}, false},
		{"an address under rules 0", 0, false, []op.Anchor{soundAnchor(1, "f1", 1, 1)}, false},
		{"an address under rules 0 with rules 1 pending", 0, true, []op.Anchor{soundAnchor(1, "f1", 1, 1)}, true},
		{"addresses under rules 1", 1, false, []op.Anchor{soundAnchor(1, "f1", 1, 1), soundAnchor(2, "f2", 2, 2)}, true},
		{"addresses under rules 2", 2, false, []op.Anchor{soundAnchor(1, "f1", 1, 1), soundAnchor(2, "f2", 2, 2)}, true},
		{"a mixed set", 1, false, []op.Anchor{soundAnchor(1, "f1", 1, 1), soundAnchor(2, "f2", 0, 0), soundAnchor(3, "f3", 0, 0)}, true},
		{"one IP twice", 1, false, []op.Anchor{soundAnchor(1, "f1", 1, 1), soundAnchor(2, "f2", 1, 2)}, false},
		{"one node ID twice", 1, false, []op.Anchor{soundAnchor(1, "f1", 1, 1), soundAnchor(2, "f2", 2, 1)}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			s := w.s
			s.Regenesis([]byte("writ-test"), c.version, c.anchors)
			if c.pending {
				s.SetUpgrade(now, c.version+1, now+100)
			}
			_, err := restored(s, func(b []byte) []byte { return b })
			if (err == nil) != c.ok || !c.ok && !errors.Is(err, state.ErrRecord) {
				t.Fatalf("%v, accepted %v", err, c.ok)
			}
		})
	}
}
