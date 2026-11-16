package fold

import (
	"slices"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
)

func (f *Fold) anchorSet(x *ctx, b *op.AnchorSet) error {
	if !x.actor().Root {
		return ErrRight
	}
	cur := f.s.Control().Anchors
	v1 := f.s.Version(x.t) >= 1
	switch {
	case v1 && !slices.Equal(f.anchors, cur):
		return ErrState
	case v1 && !authz.AnchorChange1(cur, &b.Remove, b.Add.Len(), x.t):
		return ErrState
	case !v1 && !authz.AnchorChange(f.anchors, cur, b.Remove.Len(), b.Add.Len()):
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
	network := f.s.Params().NetworkPrefix
	for c := b.Add.Cursor(); c.Next(); {
		a := c.Anchor()
		if a.HasEndpoint != v1 {
			return ErrState
		}
		if v1 && !authz.PublicAddress(&a.Endpoint.Addr, network) {
			return ErrReserved
		}
		if present(a.Validator) || !f.newKey(a.Freshness) {
			return ErrTaken
		}
		x.cosigner(a.Freshness.Alg, a.Freshness.Bytes)
	}
	keys := make(map[op.KeyID]struct{}, b.Add.Len())
	validators := make(map[op.ValidatorKey]struct{}, b.Add.Len()+b.Remove.Len())
	endpoints := make(map[op.Endpoint]struct{}, len(cur)+b.Add.Len())
	for c := b.Remove.Cursor(); c.Next(); {
		validators[c.ValidatorKey()] = struct{}{}
	}
	for _, a := range cur {
		if _, gone := validators[a.Validator]; !gone && a.Endpoint.Port != 0 {
			endpoints[a.Endpoint] = struct{}{}
		}
	}
	for c := b.Add.Cursor(); c.Next(); {
		a := c.Anchor()
		_, dupKey := keys[a.Freshness.ID()]
		_, dupValidator := validators[a.Validator]
		_, dupEndpoint := endpoints[a.Endpoint]
		if dupKey || dupValidator || v1 && dupEndpoint {
			return ErrTaken
		}
		keys[a.Freshness.ID()], validators[a.Validator], endpoints[a.Endpoint] = struct{}{}, struct{}{}, struct{}{}
	}
	f.s.SetAnchors(&b.Remove, &b.Add, x.t)
	return nil
}

func (f *Fold) rootKeys(x *ctx, b *op.RootKeys) error {
	if !x.actor().Root {
		return ErrRight
	}
	if !authz.RootThreshold(b.Threshold, b.Keys.Len()) {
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

func (f *Fold) upgrade(x *ctx, b *op.Upgrade) error {
	if !x.actor().Root {
		return ErrRight
	}
	if !authz.Upgrade(f.s.Control(), x.t, b.Version, b.At) {
		return ErrState
	}
	f.s.SetUpgrade(x.t, b.Version, b.At)
	return nil
}
