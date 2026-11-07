package follow

import (
	"bytes"
	"errors"
	"testing"
)

func TestDisputedHeads(t *testing.T) {
	fork := func(c *testChain, at int64) *source {
		return &source{c: c, edit: func(p *cmtPage) {
			for i := range p.Blocks {
				if d := &p.Blocks[i]; d.Header.Height == at {
					d.Header.LastResultsHash = bytes.Repeat([]byte{7}, 32)
					d.Commit = c.sign(&d.Header, set(c.after[at-2]))
				}
			}
		}}
	}
	for _, busy := range []bool{false, true} {
		c := busyChain(t)
		if busy {
			c.next(c.grant())
		}
		if (len(c.txs[c.top]) > 0) != busy {
			t.Fatal("the chain changed")
		}
		l := c.rooted(t)
		p := c.climber(t, l, &source{c: c}, fork(c, c.top))
		if _, err := p.Climb(ctx, c.top); !errors.Is(err, ErrConflict) {
			t.Fatalf("a head with transactions %v climbed past another signed block: %v", busy, err)
		}
		standing(t, p, Refused, ErrConflict)
		l = c.rooted(t)
		p = c.climber(t, l, &source{c: c}, fork(c, c.top))
		if _, err := c.fresh(t, p, c.top); !errors.Is(err, ErrConflict) {
			t.Fatalf("a freshness head with transactions %v and another signed block: %v", busy, err)
		}
		standing(t, p, Refused, ErrConflict)
		l = c.rooted(t)
		p = c.climber(t, l, &source{c: c}, &source{c: c})
		if _, err := c.fresh(t, p, c.top); err != nil {
			t.Fatalf("a freshness head both sources give: %v", err)
		}
		c.same(t, l)
	}
}
