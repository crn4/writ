package fold

import (
	"testing"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
)

func upgrade(author, era string, version, at uint64) call {
	return call{author: author, era: era, kind: op.KindUpgrade, body: func(b *op.Body) {
		b.Upgrade = op.Upgrade{Version: version, At: at}
	}}
}

func (n *net) toRules(v uint64) {
	n.t.Helper()
	for cur := n.s.Version(n.now); cur < v; cur = n.s.Version(n.now) {
		T := n.now + 10
		n.ok2(upgrade("root", "", cur+1, T))
		n.now = T
		n.newBlock()
	}
}

func TestUpgradeRule(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 1, 6)
	T := n.now + 100
	for _, c := range []struct {
		name string
		call call
		want error
	}{
		{"an admin", upgrade("A", "a", 1, T), ErrRight},
		{"skips a version", upgrade("root", "", 2, T), ErrState},
		{"at the block time", upgrade("root", "", 1, n.now), ErrState},
		{"in the past", upgrade("root", "", 1, n.now-1), ErrState},
		{"beyond 30 days", upgrade("root", "", 1, n.now+authz.UpgradeLead+1), ErrState},
		{"next version later", upgrade("root", "", 1, n.now+authz.UpgradeLead), nil},
		{"a second one while pending", upgrade("root", "", 2, T+100), ErrState},
		{"the same one again while pending", upgrade("root", "", 1, T), ErrState},
	} {
		if err := n.send(c.call); err != c.want {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	if c := n.s.Control(); c.AppVersion != 0 || c.Next != 1 || c.At != n.now+authz.UpgradeLead {
		t.Fatalf("control after Upgrade: %+v", c)
	}
}

func TestUpgradeHalts(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 1, 6)
	n.toRules(Rules)
	T := n.now + 100
	n.ok2(upgrade("root", "", Rules+1, T))
	errs := make([]error, 1)
	if err := n.f.Block(nil, T-1, errs); err != nil {
		t.Fatalf("a block before T: %v", err)
	}
	if err := n.f.Block(nil, T, errs); err != ErrUpgrade {
		t.Fatalf("a block at T on a release that implements rules %d: %v", Rules, err)
	}
	n.now = T
	if err := n.send(upgrade("root", "", Rules+2, T+10)); err != ErrUpgrade {
		t.Fatalf("an operation at T on a release that implements rules %d: %v", Rules, err)
	}
	n.f.known = Rules + 1
	if err := n.f.Block(nil, T, errs); err != nil {
		t.Fatalf("a block at T on a release that implements rules %d: %v", Rules+1, err)
	}
	n.ok2(upgrade("root", "", Rules+2, T+50))
	if c := n.s.Control(); c.AppVersion != Rules+1 || c.Next != Rules+2 || c.At != T+50 {
		t.Fatalf("a second Upgrade after the first took effect: %+v", c)
	}
	if err := n.f.Block(nil, T+50, errs); err != ErrUpgrade {
		t.Fatalf("a block at the second T on a release that implements rules %d: %v", Rules+1, err)
	}
}

func TestUpgradeCheckerAroundT(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 1, 6)
	n.toRules(Rules)
	T := n.now + 100
	n.ok2(upgrade("root", "", Rules+1, T))
	n.s.Commit()
	n.hold = true
	n.now = T - 20
	n.admin("B", "b", "t1", 1, 6)
	tx := n.held[0]
	const tol = 10
	for _, c := range []struct {
		name  string
		clock uint64
		want  error
	}{
		{"all probes before T", T - 15, nil},
		{"the low probe before T", T + 3, nil},
		{"all probes at or after T", T + tol, ErrUpgrade},
	} {
		ch := NewChecker(n.s, Ed25519P256{}, T-20)
		if _, err := ch.CheckAt(tx, c.clock, tol); err != c.want {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	ch := NewChecker(n.s, Ed25519P256{}, T-20)
	n.hold = false
	if _, err := ch.CheckAt(tx, T-15, tol); err != nil {
		t.Fatal(err)
	}
	errs := make([]error, 1)
	if err := ch.Propose(nil, T, errs); err != ErrUpgrade {
		t.Fatalf("a proposal at T: %v", err)
	}
	if _, err := ch.CheckAt(tx, T-15, tol); err != ErrCounter {
		t.Fatalf("the pooled operation checked again after a refused proposal: %v", err)
	}
	if err := ch.Propose(nil, T-1, errs); err != nil {
		t.Fatalf("a proposal before T after a refused one: %v", err)
	}
	c := NewChain(n.s, Ed25519P256{}, T-20)
	if _, err := c.Tick(T - 1); err != nil {
		t.Fatalf("a tick before T: %v", err)
	}
	before := n.s.Commit()
	if _, err := c.Tick(T); err != ErrUpgrade {
		t.Fatalf("a tick at T: %v", err)
	}
	if n.s.Commit() != before {
		t.Fatal("a refused block at T changed the state")
	}
}

func TestEmptyBlockAtTKeepsAppHash(t *testing.T) {
	n := newNet(t)
	T := n.now + 100
	n.ok2(upgrade("root", "", 1, T))
	before := n.s.Commit()
	errs := make([]error, 1)
	if err := n.f.Block(nil, T, errs); err != nil {
		t.Fatal(err)
	}
	if n.s.Commit() != before || n.s.Version(T) != 1 {
		t.Fatal("the switch at T wrote the state")
	}
}

func TestCheckerUpgradeVersions(t *testing.T) {
	for _, c := range []struct {
		name    string
		at      uint64
		version uint64
		want    error
	}{
		{"the rules this release implements", Rules - 1, Rules, nil},
		{"rules this release does not implement", Rules, Rules + 1, ErrNewRules},
	} {
		n := newNet(t)
		n.toRules(c.at)
		n.hold = true
		n.ok2(upgrade("root", "", c.version, n.now+100))
		n.s.Commit()
		ch := NewChecker(n.s, Ed25519P256{}, n.now)
		if _, err := ch.CheckAt(n.held[0], n.now, 0); err != c.want {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
}
