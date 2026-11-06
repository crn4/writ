package run

import (
	"testing"

	"github.com/crn4/writ/dataplane"
)

func peersOf(keys ...byte) []dataplane.Peer {
	out := make([]dataplane.Peer, len(keys))
	for i, k := range keys {
		out[i].WireGuard[0] = k
	}
	return out
}

func TestPeerWatch(t *testing.T) {
	w := newPeerWatch()
	steps := []struct {
		name   string
		peers  []dataplane.Peer
		forget bool
		grew   bool
	}{
		{name: "no peers", peers: nil},
		{name: "a first peer", peers: peersOf(5), grew: true},
		{name: "the same peer", peers: peersOf(5)},
		{name: "a second peer before the first", peers: peersOf(9, 1, 5), grew: true},
		{name: "the same set in another order", peers: peersOf(5, 9, 1)},
		{name: "a peer leaves", peers: peersOf(1, 9)},
		{name: "it comes back", peers: peersOf(9, 5, 1), grew: true},
		{name: "all leave", peers: nil},
		{name: "one comes back", peers: peersOf(1), grew: true},
		{name: "stale, then the same peer", peers: peersOf(1), forget: true, grew: true},
		{name: "a swap of one peer for another", peers: peersOf(2), grew: true},
	}
	for _, s := range steps {
		if s.forget {
			w.forget()
		}
		woke := false
		if w.see(s.peers) != s.grew {
			t.Fatalf("%s: grew %v", s.name, !s.grew)
		}
		select {
		case <-w.wake:
			woke = true
		default:
		}
		if woke != s.grew {
			t.Fatalf("%s: woke %v", s.name, woke)
		}
	}
}

func TestPeerWatchCoalesces(t *testing.T) {
	w := newPeerWatch()
	for i := range 5 {
		if !w.see(peersOf(byte(i + 1))) {
			t.Fatalf("peer %d not new", i+1)
		}
	}
	select {
	case <-w.wake:
	default:
		t.Fatal("new peers did not wake the loop")
	}
	select {
	case <-w.wake:
		t.Fatal("five new peers before one round woke the loop twice")
	default:
	}
}

func TestPeerWatchAllocs(t *testing.T) {
	w := newPeerWatch()
	a, b := peersOf(3, 1, 2), peersOf(1, 2, 3)
	w.see(a)
	w.see(b)
	if n := testing.AllocsPerRun(100, func() { w.see(a); w.see(b) }); n != 0 {
		t.Fatalf("%v allocations per plan", n)
	}
}

func TestPeerWatchForgetFromAnotherGoroutine(t *testing.T) {
	w := newPeerWatch()
	a := peersOf(1, 2, 3)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 1000 {
			w.forget()
		}
	}()
	for range 1000 {
		w.see(a)
	}
	<-done
	w.forget()
	if !w.see(a) {
		t.Fatal("peers known before forget were not new after it")
	}
}
