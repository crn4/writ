package snapshot

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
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

func TestSnapshotRefusesAnchorAddressesUnderRules0(t *testing.T) {
	p := DefaultParams()
	n := newCtlNet(t, 1, 1)
	n.next()
	n.commit(n.grant(n.quorum(), "a"))
	n.fresh++
	f := opgen.NewEd25519(fmt.Sprintf("ctl/new%d", n.fresh))
	o := n.op(op.KindAnchorSet)
	o.Body.AnchorSet = op.AnchorSet{Remove: mustV(op.NewValidators()), Add: mustA(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{9}, Freshness: f.Pub,
		HasEndpoint: true, Endpoint: op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}, Port: 26662}}))}
	extra := n.sign(&o, n.quorum(), f)
	s := honestSnap(t, n.after(), &p)
	b, tr := s.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
		c.Ops = append(c.Ops, Entry{Height: n.height, Time: n.tm, Tx: extra})
	})
	if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrTimeline) {
		t.Fatalf("an AnchorSet with an address under rules 0: %v", err)
	}
}

func (n *ctlNet) anchorAt(signers []*opgen.Key, validator byte, ep op.Endpoint, remove ...byte) []byte {
	n.fresh++
	f := opgen.NewEd25519(fmt.Sprintf("ctl/new%d", n.fresh))
	rm := make([]op.ValidatorKey, len(remove))
	for i, v := range remove {
		rm[i] = op.ValidatorKey{v}
	}
	o := n.op(op.KindAnchorSet)
	o.Body.AnchorSet = op.AnchorSet{Remove: mustV(op.NewValidators(rm...)), Add: mustA(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{validator}, Freshness: f.Pub,
		HasEndpoint: true, Endpoint: ep}))}
	return n.sign(&o, signers, f)
}

func rules1CtlNet(t *testing.T) *ctlNet {
	n, T := upgradeNet(t)
	for n.tm < T {
		n.next()
	}
	return n
}

func TestSnapshotCarriesAnchorAddresses(t *testing.T) {
	p := DefaultParams()
	n := rules1CtlNet(t)
	ep := op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}, Port: 26662}
	n.commit(n.anchorAt(n.quorum(), 9, ep))
	at := n.tm
	n.next()
	n.commit(n.grant(n.quorum(), "b"))
	s := honestSnap(t, n.after(), &p)
	c := mustVerify(t, s.b, &s.trust, &p).State.Control()
	got := c.Anchors[len(c.Anchors)-1]
	if got.Endpoint != ep || got.Since != at {
		t.Fatalf("the added anchor in the verified snapshot: %+v", got)
	}
	for _, tc := range []struct {
		name string
		edit func(ctl *Control)
	}{
		{"a second AnchorSet in the block", func(ctl *Control) {
			op := ctl.Ops[len(ctl.Ops)-1]
			ctl.Ops = append(ctl.Ops, Entry{Height: op.Height, Time: op.Time,
				Tx: n.anchorAt(n.quorum(), 10, op2(203, 0, 113, 8))})
		}},
		{"two changes on five anchors", func(ctl *Control) {
			ctl.Ops = append(ctl.Ops, Entry{Height: n.height, Time: n.tm, Tx: n.anchorAt(n.quorum(), 10, op2(203, 0, 113, 8), 1)})
		}},
		{"an address already in the set", func(ctl *Control) {
			ctl.Ops = append(ctl.Ops, Entry{Height: n.height, Time: n.tm, Tx: n.anchorAt(n.quorum(), 10, ep)})
		}},
		{"a loopback address", func(ctl *Control) {
			ctl.Ops = append(ctl.Ops, Entry{Height: n.height, Time: n.tm, Tx: n.anchorAt(n.quorum(), 10, op2(127, 0, 0, 1))})
		}},
	} {
		b, tr := s.reseal(t, &p, func(ctl *Control, _ [][]byte, _ *Head) { tc.edit(ctl) })
		if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrTimeline) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func op2(a, b, c, d byte) op.Endpoint {
	return op.Endpoint{Addr: op.Address{Addr: [16]byte{a, b, c, d}, Size: 4}, Port: 26662}
}

func TestSnapshotRegenesisKeepsAnchorAddresses(t *testing.T) {
	p := DefaultParams()
	n := rules1CtlNet(t)
	ep := op2(203, 0, 113, 7)
	n.commit(n.anchorAt(n.quorum(), 9, ep))
	n.next()
	n.regen(1, n.quorum())
	n.chain.Implements(2)
	n.next()
	n.commit(n.grant(n.quorum(), "c"))
	s := honestSnap(t, n.after(), &p)
	c := mustVerify(t, s.b, &s.trust, &p).State.Control()
	got := c.Anchors[len(c.Anchors)-1]
	if got.Endpoint != ep || got.Since != 0 {
		t.Fatalf("the addressed anchor after Regenesis: %+v", got)
	}
}

func TestSnapshotRefusesAddressesInTheManifestsPreviousSet(t *testing.T) {
	p := DefaultParams()
	n := newCtlNet(t, 1, 1)
	n.next()
	n.commit(n.grant(n.quorum(), "a"))
	in := n.after()
	var items []op.Anchor
	for c := in.AnchorsPrev.Cursor(); c.Next(); {
		items = append(items, c.Anchor())
	}
	items[0].HasEndpoint, items[0].Endpoint = true, op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, 7}, Size: 4}, Port: 26662}
	in.AnchorsPrev = mustA(op.NewAnchors(items...))
	f, err := Build(in, &p)
	if err != nil {
		t.Fatal(err)
	}
	tr := trustOf(&f, in.Genesis)
	if _, err := Verify(f.Append(nil), &tr, &p); err == nil {
		t.Fatal("a manifest naming an address in the previous anchor set verified")
	}
}
