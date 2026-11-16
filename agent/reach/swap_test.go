package reach

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/relay"
)

func TestAnchorsAndRelaysSwap(t *testing.T) {
	r1, r2, r3 := ap("192.0.2.1:26662"), ap("192.0.2.2:26662"), ap("192.0.2.3:26662")
	cases := []struct {
		name   string
		relays []netip.AddrPort
		via    netip.AddrPort
	}{
		{"a relay kept at another index", []netip.AddrPort{r3, r2}, r2},
		{"the relay in use removed", []netip.AddrPort{r3}, r3},
		{"no relays left", nil, netip.AddrPort{}},
		{"the same relays", []netip.AddrPort{r1, r2}, r2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			self, silent := newNode(t, 1), newNode(t, 3)
			seq, err := OpenSeq(filepath.Join(t.TempDir(), "seq"))
			if err != nil {
				t.Fatal(err)
			}
			old, added := &fakeAnchor{}, &fakeAnchor{}
			at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
			var book Book
			s := &sets{got: map[[32]byte][]string{}}
			w := New(Config{ChainID: chain, Key: &self.key, Timeout: time.Second, MaxTargets: 16, Switch: 5 * time.Second, Session: 200 * time.Second,
				Now: func() time.Time { return at }, Anchors: []Anchor{old}, Relays: []netip.AddrPort{r1, r2}, Seq: seq, Book: &book, Set: s.set,
				Log: slog.New(slog.DiscardHandler), Policy: Policy{Network: network}})
			sp := silent.peer(t)
			snap := &Snapshot{Self: self.pub, Height: 5, Hash: [32]byte{5}, Port: 51820, Peers: []Peer{sp}}
			if err := w.Round(context.Background(), snap, &Local{}); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				at = at.Add(6 * time.Second)
				w.Rotate(snap, []Stat{{WireGuard: silent.wg, Tx: uint64(at.Unix())}})
			}
			if got, _ := book.Endpoint(&silent.wg); got != relay.Target(r2, &sp.ID) {
				t.Fatalf("before the swap %q", got)
			}
			w.SetAnchors([]Anchor{added})
			w.SetRelays(c.relays)
			added.answer = []*endpoint.Record{}
			w.Round(context.Background(), snap, &Local{})
			if len(old.queries) != 1 || len(added.queries) != 1 {
				t.Fatalf("queries: %d to the old anchor, %d to the added one", len(old.queries), len(added.queries))
			}
			got, ok := book.Endpoint(&silent.wg)
			if want := c.via.IsValid(); ok != want || want && got != relay.Target(c.via, &sp.ID) {
				t.Fatalf("after the swap %q %v, want through %v", got, ok, c.via)
			}
		})
	}
}
