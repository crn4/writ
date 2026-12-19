package state

import (
	"errors"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

var ErrGenesis = errors.New("state: invalid genesis")

type Genesis struct {
	ChainID    []byte
	AppVersion uint64
	Params     params.Params
	RootKeys   []op.PubKey
	Threshold  uint8
	Anchors    []op.Anchor
}

func empty() *State {
	s := &State{
		keyIndex: make(map[op.KeyID]KID),
		refs:     make(map[refID]refEntry),
		names:    make(map[uint64]FID),
		ipv4:     make(map[uint64]FID),
		subjects: make(map[uint64]KID),
		labels:   labels{ids: make(map[labelKey]uint32)},
		trie:     trie{children: make(map[uint64]uint32), parent: []uint32{0}, depth: []uint8{0}},
	}
	return s
}

func RootThreshold(threshold uint8, keys int) bool {
	return int(threshold)*2 > keys
}

func New(g *Genesis) (*State, error) {
	if err := g.Params.Validate(); err != nil {
		return nil, err
	}
	n := len(g.RootKeys)
	if len(g.ChainID) == 0 || len(g.ChainID) > op.MaxChainID || n == 0 || n > op.MaxSignatures ||
		!RootThreshold(g.Threshold, n) || int(g.Threshold) > n || len(g.Anchors) == 0 {
		return nil, ErrGenesis
	}
	s := empty()
	c := &s.control
	c.ChainID = append([]byte(nil), g.ChainID...)
	c.AppVersion, c.Params, c.Threshold = g.AppVersion, g.Params, g.Threshold
	for _, k := range g.RootKeys {
		if _, dup := s.keyIndex[k.ID()]; dup {
			return nil, ErrGenesis
		}
		c.RootKeys = append(c.RootKeys, s.addKey(newKey(k, RoleRoot, 0)))
	}
	addressed := g.AppVersion >= 1
	for i, a := range g.Anchors {
		if _, dup := s.keyIndex[a.Freshness.ID()]; dup {
			return nil, ErrGenesis
		}
		if a.HasEndpoint != addressed || addressed && (!a.Endpoint.Valid() || !params.PublicAddress(&a.Endpoint.Addr, g.Params.NetworkPrefix)) {
			return nil, ErrGenesis
		}
		for _, b := range g.Anchors[:i] {
			if b.Validator == a.Validator || addressed && a.Endpoint.Clashes(&b.Endpoint) {
				return nil, ErrGenesis
			}
		}
		anchor := Anchor{Validator: a.Validator, Freshness: s.addKey(newKey(a.Freshness, RoleFreshness, 0))}
		if addressed {
			anchor.Endpoint = a.Endpoint
		}
		c.Anchors = append(c.Anchors, anchor)
	}
	if !AnchorsSound(c.Anchors, s.freshnessKey, g.AppVersion) {
		return nil, ErrGenesis
	}
	s.dirty.control = true
	s.Release()
	return s, nil
}
