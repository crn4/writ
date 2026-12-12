package chain

import (
	"slices"
	"testing"

	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
)

func TestRefreshPinsUntilTrusted(t *testing.T) {
	pins := []genesis.Key{genesis.KeyOf(pub("fresh")), genesis.KeyOf(pub("next"))}
	for _, tc := range []struct {
		name   string
		root   follow.Trust
		pinned bool
	}{
		{name: "below the trusted block", root: follow.Trust{Height: 3}, pinned: true},
		{name: "at the trusted block", root: follow.Trust{Height: 1, Hash: [32]byte{7}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := testLedger(t)
			if err := l.Tick(1, l.Time()+1); err != nil {
				t.Fatal(err)
			}
			c := rosterChain(t, l, tc.root, pins)
			if err := l.Tick(2, l.Time()+1); err != nil {
				t.Fatal(err)
			}
			if err := c.Refresh(); err != nil {
				t.Fatal(err)
			}
			k, err := c.Keys()
			if err != nil {
				t.Fatal(err)
			}
			if got := slices.ContainsFunc(k, func(a fresh.Anchor) bool { return a.ID == pub("next").ID() }); got != tc.pinned {
				t.Fatalf("a pinned key not in the state among the keys %v, want %v", got, tc.pinned)
			}
		})
	}
}
