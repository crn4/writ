package fold

import (
	"testing"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
)

func TestAnchorSet1CheckerPoolOneAnchorSetV1(t *testing.T) {
	n := rules1Net(t, 1)
	c := NewChain(n.s, n.f.verify, n.now)
	c.Implements(1)
	n.hold = true
	n.okErr(n.anchorSet(nil, n.newAnchor(9, endpoint(203, 0, 113, 7, 26662))))
	n.okErr(n.anchorSet(nil, n.newAnchor(10, endpoint(203, 0, 113, 8, 26662))))
	txs := n.take()
	if err := c.Check(txs[0]); err != nil {
		t.Fatalf("first: %v", err)
	}
	if err := c.Check(txs[1]); err != ErrState {
		t.Fatalf("second in the pool: %v", err)
	}
	errs := make([]error, 2)
	if err := c.Propose(txs, n.now, errs); err != nil {
		t.Fatal(err)
	}
	if errs[0] != nil || errs[1] != ErrState {
		t.Fatalf("proposal: %v", errs)
	}
	if err := c.Check(txs[1]); err != ErrState {
		t.Fatalf("second in the pool after a proposal: %v", err)
	}
	if _, err := c.Finalize(txs[:1], n.now+1, errs[:1]); err != nil || errs[0] != nil {
		t.Fatalf("finalize: %v %v", err, errs[0])
	}
	if err := c.Check(txs[1]); err != nil {
		t.Fatalf("second in the next block: %v", err)
	}
}

func TestAnchorSet1OnePerBlockRollsBackWithAFailedOp(t *testing.T) {
	n := rules1Net(t, 1)
	bad := n.newAnchor(9, endpoint(203, 0, 113, 7, 26662))
	n.pub("not-the-anchor")
	err := n.send(call{author: "root", kind: op.KindAnchorSet, sign: []string{"not-the-anchor"}, body: func(b *op.Body) {
		b.AnchorSet = op.AnchorSet{Remove: must(op.NewValidators()), Add: must(op.NewAnchors(bad))}
	}})
	if err != ErrSignature {
		t.Fatalf("bad cosignature: %v", err)
	}
	if err := n.anchorSet(nil, n.newAnchor(10, endpoint(203, 0, 113, 8, 26662))); err != nil {
		t.Fatalf("a valid AnchorSet after a refused one in the same block: %v", err)
	}
	c := NewChain(n.s, n.f.verify, n.now)
	c.Implements(1)
	n.newBlock()
	n.hold = true
	n.pub("not-the-anchor-2")
	bad2 := n.newAnchor(11, endpoint(203, 0, 113, 9, 26662))
	n.okErr(n.send(call{author: "root", kind: op.KindAnchorSet, sign: []string{"not-the-anchor-2"}, body: func(b *op.Body) {
		b.AnchorSet = op.AnchorSet{Remove: must(op.NewValidators()), Add: must(op.NewAnchors(bad2))}
	}}))
	n.counters["root"]--
	n.okErr(n.anchorSet(nil, n.newAnchor(12, endpoint(203, 0, 113, 10, 26662))))
	txs := n.take()
	if err := c.Check(txs[0]); err != ErrSignature {
		t.Fatalf("pool, bad cosignature: %v", err)
	}
	if err := c.Check(txs[1]); err != nil {
		t.Fatalf("pool, a valid AnchorSet after a refused one: %v", err)
	}
	errs := make([]error, 2)
	if _, err := c.Finalize(txs, n.now+1, errs); err != nil || errs[0] != ErrSignature || errs[1] != nil {
		t.Fatalf("block: %v %v", err, errs)
	}
}

func TestAnchorSet1ReplaceThenSecondInBlock(t *testing.T) {
	n := rules1Net(t, 2)
	if err := n.anchorSet([]byte{2}, n.newAnchor(9, endpoint(203, 0, 113, 7, 26662))); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if err := n.anchorSet(nil, n.newAnchor(10, endpoint(203, 0, 113, 8, 26662))); err != ErrState {
		t.Fatalf("a second AnchorSet after a replace in one block: %v", err)
	}
}

func TestAnchorSet1AddsSameEndpoint(t *testing.T) {
	n := rules1Net(t, 1)
	ep := endpoint(203, 0, 113, 7, 26662)
	if err := n.anchorSet(nil, n.newAnchor(9, ep), n.newAnchor(10, ep)); err != ErrTaken {
		t.Fatalf("two added anchors at one address: %v", err)
	}
}

func TestAnchorSet1NetworkAddress(t *testing.T) {
	n := rules1Net(t, 1)
	net := n.s.Params().NetworkPrefix
	var a op.Address
	copy(a.Addr[:], net[:])
	a.Size, a.Addr[15] = 16, 1
	if err := n.anchorSet(nil, n.newAnchor(9, op.Endpoint{Addr: a, Port: 443, P2PPort: 444, NodeID: [20]byte{1}})); err != ErrReserved {
		t.Fatalf("an address in the network's /48: %v", err)
	}
}

func TestAnchorSet1RevokesFirstWithAnchorSet(t *testing.T) {
	n := rules1Net(t, 1)
	n.admin("A", "a", "t1", 2, 60)
	c := NewChain(n.s, n.f.verify, n.now)
	c.Implements(1)
	n.hold = true
	n.okErr(n.anchorSet(nil, n.newAnchor(9, endpoint(203, 0, 113, 7, 26662))))
	n.okErr(n.revokeEra("A", "", "a"))
	txs := n.take()
	for i, tx := range txs {
		if err := c.Check(tx); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	errs := make([]error, 2)
	if _, err := c.Finalize(txs, n.now+1, errs); err != nil || errs[0] != nil || errs[1] != nil {
		t.Fatalf("block: %v %v", err, errs)
	}
}

func TestAnchorSet1KeptAnchorKeepsSince(t *testing.T) {
	n := rules1Net(t, 1)
	if err := n.anchorSet(nil, n.newAnchor(9, endpoint(203, 0, 113, 7, 26662))); err != nil {
		t.Fatal(err)
	}
	n.now += authz.AnchorTenure
	n.newBlock()
	if err := n.anchorSet(nil, n.newAnchor(10, endpoint(203, 0, 113, 8, 26662))); err != nil {
		t.Fatal(err)
	}
	n.newBlock()
	if err := n.anchorSet([]byte{1}); err != nil {
		t.Fatalf("removing the genesis anchor once the first added one is 30 days in: %v", err)
	}
}
