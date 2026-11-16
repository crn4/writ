package snapshot

import (
	"errors"
	"slices"
	"testing"

	"github.com/crn4/writ/regen"
)

func upgradeNet(t *testing.T) (*ctlNet, uint64) {
	n := newCtlNet(t, 3, 2)
	n.chain.Implements(2)
	n.next()
	n.commit(n.grant(n.quorum(), "a"))
	n.next()
	T := n.tm + 25
	n.commit(n.upgrade(n.quorum(), 1, T))
	return n, T
}

func TestSnapshotCarriesUpgrade(t *testing.T) {
	p := DefaultParams()
	check := func(name string, n *ctlNet, cur, next, at uint64) {
		t.Helper()
		s := honestSnap(t, n.after(), &p)
		c := mustVerify(t, s.b, &s.trust, &p).State.Control()
		if c.AppVersion != cur || c.Next != next || c.At != at {
			t.Fatalf("%s: verified control %+v", name, c)
		}
	}
	n, T := upgradeNet(t)
	check("pending", n, 0, 1, T)
	n.next()
	n.next()
	n.next()
	n.commit(n.grant(n.quorum(), "b"))
	check("taken effect", n, 0, 1, T)
	n.next()
	n.commit(n.upgrade(n.quorum(), 2, n.tm+30))
	check("a second Upgrade folds the first", n, 1, 2, n.tm+30)

	n, T = upgradeNet(t)
	for n.tm < T {
		n.next()
	}
	n.commit(n.upgrade(n.quorum(), 2, n.tm+30))
	check("a second Upgrade as the first operation after T", n, 1, 2, n.tm+30)

	n, T = upgradeNet(t)
	n.tm = T + 100
	n.regen(0, n.quorum())
	n.chain.Implements(2)
	n.next()
	n.commit(n.grant(n.quorum(), "c"))
	check("Regenesis cancels a pending switch", n, 0, 0, 0)

	n, T = upgradeNet(t)
	n.next()
	n.next()
	n.next()
	n.commit(n.grant(n.quorum(), "b"))
	n.regen(1, n.quorum())
	n.chain.Implements(2)
	n.next()
	n.commit(n.grant(n.quorum(), "c"))
	check("Regenesis after the switch keeps the new rules", n, 1, 0, 0)
}

func TestSnapshotRefusesUpgrade(t *testing.T) {
	p := DefaultParams()
	for _, c := range []struct {
		name string
		edit func(n *ctlNet, ctl *Control, T uint64)
		want error
	}{
		{"a second Upgrade while pending", func(n *ctlNet, ctl *Control, T uint64) {
			ctl.Ops = append(ctl.Ops, Entry{Height: n.height, Time: n.tm, Tx: n.upgrade(n.quorum(), 2, T+10)})
		}, ErrTimeline},
		{"an Upgrade skipping a version", func(n *ctlNet, ctl *Control, T uint64) {
			ctl.Ops[len(ctl.Ops)-1].Tx = n.upgrade(n.quorum(), 2, T)
		}, ErrTimeline},
		{"the Upgrade dropped", func(n *ctlNet, ctl *Control, T uint64) {
			ctl.Ops = slices.Delete(ctl.Ops, len(ctl.Ops)-1, len(ctl.Ops))
		}, ErrControlEnd},
		{"the Upgrade at another T", func(n *ctlNet, ctl *Control, T uint64) {
			n.counter--
			ctl.Ops[len(ctl.Ops)-1].Tx = n.upgrade(n.quorum(), 1, T+1)
		}, ErrControlEnd},
	} {
		n, T := upgradeNet(t)
		s := honestSnap(t, n.after(), &p)
		b, tr := s.reseal(t, &p, func(ctl *Control, _ [][]byte, _ *Head) { c.edit(n, ctl, T) })
		v, err := NewVerifier(&p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(b, &tr); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

func TestSnapshotRegenesisVersion(t *testing.T) {
	p := DefaultParams()
	for _, c := range []struct {
		name    string
		version uint64
		want    error
		afterT  bool
	}{
		{"the rules at H", 0, nil, false},
		{"the next rules before T", 1, regen.ErrVersion, false},
		{"the old rules after T", 0, regen.ErrVersion, true},
		{"the next rules after T", 1, nil, true},
	} {
		n, T := upgradeNet(t)
		n.next()
		if c.afterT {
			for n.tm < T {
				n.next()
			}
			n.commit(n.grant(n.quorum(), "b"))
		}
		n.regen(c.version, n.quorum())
		n.chain.Implements(2)
		n.next()
		n.commit(n.grant(n.quorum(), "c"))
		if _, err := Build(n.after(), &p); !errors.Is(err, c.want) && err != c.want {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestSnapshotRegenesisVersionBindsTheEnd(t *testing.T) {
	p := DefaultParams()
	n, T := upgradeNet(t)
	for n.tm < T+5 {
		n.next()
	}
	n.regen(1, n.quorum())
	n.chain.Implements(2)
	n.next()
	n.commit(n.grant(n.quorum(), "c"))
	s := honestSnap(t, n.after(), &p)
	if c := mustVerify(t, s.b, &s.trust, &p).State.Control(); c.AppVersion != 1 || c.At != 0 {
		t.Fatalf("Regenesis at a genesis time past T: %+v", c)
	}
	b, tr := s.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
		r := *c.Regenesis[0].Record
		r.AppVersion = 0
		signRecord(&r, n.quorum())
		c.Regenesis[0].Record = &r
	})
	if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrControlEnd) {
		t.Fatalf("a record with the rules at H while the state took the rules at its genesis: %v", err)
	}
}
