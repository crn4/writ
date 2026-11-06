package mobile

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type fakeGate struct {
	due, pass bool
	rounds    int
}

func (g *fakeGate) Due(uint64) bool { return g.due }
func (g *fakeGate) Fresh() bool     { return g.pass }
func (g *fakeGate) Round(context.Context, []fresh.Anchor, func() uint64) (bool, error) {
	g.rounds++
	return g.pass, nil
}

func TestRoundRetry(t *testing.T) {
	g := &fakeGate{}
	var force atomic.Bool
	settled := 0
	now := time.Unix(1_800_000_000, 0)
	r := &rounds{g: g, settle: func() { settled++ }, force: &force, now: func() time.Time { return now }, base: 40 * time.Millisecond, most: 100 * time.Millisecond}
	if r.Due(0) {
		t.Fatal("due before any round")
	}
	force.Store(true)
	if !r.Due(0) || r.Due(0) {
		t.Fatal("a forced round is not due exactly once")
	}
	for _, wait := range []time.Duration{40 * time.Millisecond, 80 * time.Millisecond, 100 * time.Millisecond, 100 * time.Millisecond} {
		r.Round(context.Background(), nil, nil)
		if r.Due(0) {
			t.Fatalf("a retry due at once after a failed round, want after %v", wait)
		}
		now = now.Add(wait - time.Millisecond)
		if r.Due(0) {
			t.Fatalf("a retry due before %v", wait)
		}
		now = now.Add(time.Millisecond)
		if !r.Due(0) {
			t.Fatalf("no retry after %v", wait)
		}
	}
	g.pass = true
	r.Round(context.Background(), nil, nil)
	if r.Due(0) || settled != 5 || g.rounds != 5 {
		t.Fatalf("after a passed round: due %v, settled %d, rounds %d", r.Due(0), settled, g.rounds)
	}
	g.due = true
	if !r.Due(0) {
		t.Fatal("the gate's own schedule is ignored")
	}
}

func TestServerKeyByNode(t *testing.T) {
	server, other := op.KeyID{1}, op.KeyID{2}
	ids := map[state.FID]op.KeyID{3: other, 5: server, 7: other}
	id := func(f state.FID) op.KeyID { return ids[f] }
	peers := []dataplane.Peer{{Node: 3, WireGuard: [32]byte{3}}, {Node: 5, WireGuard: [32]byte{5}}, {Node: 7, WireGuard: [32]byte{7}}}
	for _, tc := range []struct {
		name  string
		peers []dataplane.Peer
		want  *[32]byte
	}{
		{"the server among others", peers, &[32]byte{5}},
		{"the server last", []dataplane.Peer{peers[0], peers[2], peers[1]}, &[32]byte{5}},
		{"no server", []dataplane.Peer{peers[0], peers[2]}, nil},
		{"no peers", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := serverKey(tc.peers, id, server)
			if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
				t.Fatalf("%v, want %v", got, tc.want)
			}
		})
	}
}
