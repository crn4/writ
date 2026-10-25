package fold

import (
	"slices"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func (f *Fold) anchorSet(x *ctx, b *op.AnchorSet) error {
	if !f.root(x) {
		return ErrRight
	}
	cur := f.s.Control().Anchors
	if 3*(changed(f.anchors, cur)+b.Remove.Len()+b.Add.Len()) >= len(f.anchors) {
		return ErrState
	}
	present := func(v op.ValidatorKey) bool {
		for _, a := range cur {
			if a.Validator == v {
				return true
			}
		}
		return false
	}
	for c := b.Remove.Cursor(); c.Next(); {
		if !present(c.ValidatorKey()) {
			return ErrRef
		}
	}
	for c := b.Add.Cursor(); c.Next(); {
		a := c.Anchor()
		if present(a.Validator) || !f.newKey(a.Freshness) {
			return ErrTaken
		}
		x.cosigner(a.Freshness.Alg, a.Freshness.Bytes)
	}
	keys := make(map[op.KeyID]struct{}, b.Add.Len())
	validators := make(map[op.ValidatorKey]struct{}, b.Add.Len()+b.Remove.Len())
	for c := b.Remove.Cursor(); c.Next(); {
		validators[c.ValidatorKey()] = struct{}{}
	}
	for c := b.Add.Cursor(); c.Next(); {
		a := c.Anchor()
		_, dupKey := keys[a.Freshness.ID()]
		_, dupValidator := validators[a.Validator]
		if dupKey || dupValidator {
			return ErrTaken
		}
		keys[a.Freshness.ID()], validators[a.Validator] = struct{}{}, struct{}{}
	}
	f.s.SetAnchors(&b.Remove, &b.Add)
	return nil
}

func changed(from, to []state.Anchor) int {
	n := 0
	for _, set := range [2][2][]state.Anchor{{from, to}, {to, from}} {
		for _, a := range set[0] {
			if !slices.ContainsFunc(set[1], func(b state.Anchor) bool { return b.Validator == a.Validator }) {
				n++
			}
		}
	}
	return n
}

func (f *Fold) rootKeys(x *ctx, b *op.RootKeys) error {
	if !f.root(x) {
		return ErrRight
	}
	if int(b.Threshold)*2 <= b.Keys.Len() {
		return ErrState
	}
	for c := b.Keys.Cursor(); c.Next(); {
		k := c.PubKey()
		if !f.newKey(k) {
			return ErrTaken
		}
		x.cosigner(k.Alg, k.Bytes)
	}
	if err := f.distinct(b.Keys); err != nil {
		return err
	}
	f.s.SetRootKeys(&b.Keys, b.Threshold)
	return nil
}

func (f *Fold) distinct(keys op.PubKeys) error {
	seen := make(map[op.KeyID]struct{}, keys.Len())
	for c := keys.Cursor(); c.Next(); {
		id := c.PubKey().ID()
		if _, dup := seen[id]; dup {
			return ErrTaken
		}
		seen[id] = struct{}{}
	}
	return nil
}
