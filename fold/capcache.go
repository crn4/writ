package fold

import (
	"bytes"
	"slices"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type parsedCaps struct {
	raw   []byte
	has   [op.ActRouteOwn + 1]bool
	areas [op.ActRouteOwn + 1][]op.AreaItem
}

func (c *parsedCaps) covers(act op.Action, p op.Path) bool {
	for _, item := range c.areas[act] {
		if item.Covers(p) {
			return true
		}
	}
	return false
}

func (f *Fold) capsOf(e state.EID) *parsedCaps {
	if int(e) >= len(f.capCache) {
		f.capCache = slices.Grow(f.capCache, int(e)+1-len(f.capCache))[:int(e)+1]
	}
	c := &f.capCache[e]
	raw := f.s.EraCaps(e)
	if c.raw != nil && bytes.Equal(c.raw, raw) {
		return c
	}
	c.raw = append(c.raw[:0], raw...)
	c.has = [op.ActRouteOwn + 1]bool{}
	for i := range c.areas {
		c.areas[i] = c.areas[i][:0]
	}
	caps, err := op.ParseCaps(c.raw)
	if err != nil {
		c.raw = c.raw[:0]
		return c
	}
	for cur := caps.Cursor(); cur.Next(); {
		cp := cur.Cap()
		c.has[cp.Action] = true
		for a := cp.Area.Cursor(); a.Next(); {
			c.areas[cp.Action] = append(c.areas[cp.Action], a.AreaItem())
		}
	}
	return c
}
