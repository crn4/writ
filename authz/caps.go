package authz

import (
	"bytes"
	"slices"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type Caps struct {
	raw   []byte
	has   [op.ActLast + 1]bool
	areas [op.ActLast + 1][]op.AreaItem
}

func (c *Caps) Load(raw []byte) {
	if c.raw != nil && bytes.Equal(c.raw, raw) {
		return
	}
	c.raw = append(c.raw[:0], raw...)
	c.has = [op.ActLast + 1]bool{}
	for i := range c.areas {
		c.areas[i] = c.areas[i][:0]
	}
	caps, err := op.ParseCaps(c.raw)
	if err != nil {
		c.raw = c.raw[:0]
		return
	}
	for cur := caps.Cursor(); cur.Next(); {
		cp := cur.Cap()
		c.has[cp.Action] = true
		for a := cp.Area.Cursor(); a.Next(); {
			c.areas[cp.Action] = append(c.areas[cp.Action], a.AreaItem())
		}
	}
}

func (c *Caps) Has(act op.Action) bool {
	return c.has[act]
}

func (c *Caps) covers(act op.Action, p op.Path) bool {
	for _, item := range c.areas[act] {
		if item.Covers(p) {
			return true
		}
	}
	return false
}

func (c *Caps) Covers(act op.Action, paths ...op.Path) bool {
	if !c.has[act] {
		return false
	}
	for _, p := range paths {
		if !c.covers(act, p) {
			return false
		}
	}
	return true
}

func (c *Caps) CoversAll(act op.Action, area op.Path, tags op.Paths) bool {
	if !c.has[act] || !c.covers(act, area) {
		return false
	}
	for t := tags.Cursor(); t.Next(); {
		if !c.covers(act, t.Path()) {
			return false
		}
	}
	return true
}

type Rules struct {
	s    *state.State
	caps []Caps
	none Caps
}

func New(s *state.State) Rules {
	return Rules{s: s}
}

func (r *Rules) Reset(s *state.State) {
	r.s = s
}

func (r *Rules) Caps(e state.EID) *Caps {
	if e == state.NoEra {
		return &r.none
	}
	if int(e) >= len(r.caps) {
		r.caps = slices.Grow(r.caps, int(e)+1-len(r.caps))[:int(e)+1]
	}
	c := &r.caps[e]
	c.Load(r.s.EraCaps(e))
	return c
}
