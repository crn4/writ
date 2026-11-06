package run

import (
	"bytes"
	"slices"
	"sync/atomic"

	"github.com/crn4/writ/dataplane"
)

type peerWatch struct {
	known [][32]byte
	next  [][32]byte
	reset atomic.Bool
	wake  chan struct{}
}

func newPeerWatch() *peerWatch { return &peerWatch{wake: make(chan struct{}, 1)} }

func compareKeys(a, b [32]byte) int { return bytes.Compare(a[:], b[:]) }

func (w *peerWatch) see(peers []dataplane.Peer) bool {
	if w.reset.Swap(false) {
		w.known = w.known[:0]
	}
	w.next = w.next[:0]
	for i := range peers {
		w.next = append(w.next, peers[i].WireGuard)
	}
	slices.SortFunc(w.next, compareKeys)
	grew := false
	for _, k := range w.next {
		if _, ok := slices.BinarySearchFunc(w.known, k, compareKeys); !ok {
			grew = true
			break
		}
	}
	w.known, w.next = w.next, w.known
	if grew {
		select {
		case w.wake <- struct{}{}:
		default:
		}
	}
	return grew
}

func (w *peerWatch) forget() { w.reset.Store(true) }
