package follow

import (
	"errors"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
)

func (c *testChain) toRules(v uint64) {
	c.t.Helper()
	for cur := c.ref.State().Version(c.ref.Time()); cur < v; cur = c.ref.State().Version(c.ref.Time()) {
		T := int64(c.ref.Time()) + 2*gap
		up := op.Op{Kind: op.KindUpgrade}
		up.Body.Upgrade = op.Upgrade{Version: cur + 1, At: uint64(T)}
		c.next(c.rootOp(&up))
		c.nextAt(T)
	}
}

func TestUpgradeStopsTheFollower(t *testing.T) {
	for _, afterT := range []string{"grant", "empty"} {
		c := newTestChain(t, 4)
		c.ref.Implements(fold.Rules + 1)
		c.next(c.grant())
		c.toRules(fold.Rules)
		T := int64(c.ref.Time()) + 3*gap
		up := op.Op{Kind: op.KindUpgrade}
		up.Body.Upgrade = op.Upgrade{Version: fold.Rules + 1, At: uint64(T)}
		c.next(c.rootOp(&up))
		c.next(c.grant())
		before := c.top
		c.nextAt(T)
		if afterT == "grant" {
			c.next(c.grant())
		}
		c.quiet(2)
		dir := t.TempDir()
		l := c.ledgerIn(dir)
		if err := l.ApplyAt(1, c.txs[1], uint64(c.headers[1].Time.Unix())); err != nil {
			t.Fatal(err)
		}
		p := c.climber(t, l, &source{c: c})
		err := climb(t, p, c.top)

		if !errors.Is(err, ErrUpgrade) || errors.Is(err, ErrDiverged) || Code(err) != "update" || int64(l.Height()) != before {
			t.Fatalf("%s after T: %v at %d", afterT, err, l.Height())
		}
		again, err := ledger.Open(dir, fold.Ed25519P256{})
		if err != nil || int64(again.Height()) != before {
			t.Fatalf("reopened: %v at %d", err, again.Height())
		}
		again.Implements(fold.Rules + 1)
		if err := climb(t, c.climber(t, again, &source{c: c}), c.top); err != nil {
			t.Fatalf("with rules %d: %v", fold.Rules+1, err)
		}
		c.same(t, again)
	}
}

func TestBootStopsAtUnknownRules(t *testing.T) {
	c := newTestChain(t, 4)
	c.ref.Implements(fold.Rules + 1)
	c.next(c.grant())
	c.toRules(fold.Rules)
	T := int64(c.ref.Time()) + 3*gap
	up := op.Op{Kind: op.KindUpgrade}
	up.Body.Upgrade = op.Upgrade{Version: fold.Rules + 1, At: uint64(T)}
	c.next(c.rootOp(&up))
	c.nextAt(T)
	c.next(c.grant())
	at := c.top
	c.quiet(2)
	file := c.snapshotAt(at, 0)
	first := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 512}
	second := &snapSource{source: &source{c: c}, file: file, height: uint64(at), piece: 512}
	b, _ := c.boot(t, c.trust(c.top), first, second)
	if _, err := b.Run(ctx); !errors.Is(err, ErrUpgrade) {
		t.Fatalf("a snapshot under unknown rules: %v", err)
	}
	if (first.pieces == 0) == (second.pieces == 0) {
		t.Fatalf("pieces asked: %d, then %d", first.pieces, second.pieces)
	}
	absent(t, b.staging(), b.marker())
}

func TestPendingBelowUnknownRulesTellsOnlyOnSignedBlocks(t *testing.T) {
	c := newTestChain(t, 4)
	c.ref.Implements(fold.Rules + 1)
	c.next(c.grant())
	c.toRules(fold.Rules)
	T := int64(c.ref.Time()) + 3*gap
	up := op.Op{Kind: op.KindUpgrade}
	up.Body.Upgrade = op.Upgrade{Version: fold.Rules + 1, At: uint64(T)}
	c.next(c.rootOp(&up))
	before := c.top
	c.nextAt(T)
	c.next(c.grant())
	c.quiet(2)
	root := c.trust(c.top)
	for _, tc := range []struct {
		name    string
		src     Through
		upgrade bool
	}{
		{"signed blocks", &source{c: c}, true},
		{"blocks past the switch without the set's signatures", &source{c: c, edit: func(p *cmtPage) {
			for i := range p.Blocks {
				if p.Blocks[i].Header.Height > before {
					p.Blocks[i].Commit = c.commits[1]
				}
			}
		}}, false},
		{"an answer that says so in words", &source{c: c, err: errors.New(ErrUpgrade.Error())}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := c.pinned(t, c.ledger(), root, c.now, tc.src)
			_, err := c.fresh(t, p, c.top)
			if err == nil || errors.Is(err, ErrUpgrade) != tc.upgrade || !errors.Is(err, ErrPending) && tc.upgrade {
				t.Fatalf("a pulse check below a switch to unknown rules: %v", err)
			}
			standing(t, p, Pending, nil)
		})
	}
}
