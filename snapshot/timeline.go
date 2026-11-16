package snapshot

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/state"
)

var (
	ErrGenesisDoc = errors.New("snapshot: genesis document does not parse or names keys outside the state")
	ErrTimeline   = errors.New("snapshot: control timeline is invalid")
	ErrControlEnd = errors.New("snapshot: control timeline does not end at the state's control")
	ErrParamsDoc  = errors.New("snapshot: state parameters differ from the genesis document")
)

type origin struct {
	hash      [32]byte
	ok        bool
	chainID   []byte
	roots     []op.PubKey
	threshold uint8
	anchors   []op.Anchor
	params    params.Params
}

type rootVersion struct {
	at        uint32
	lo, hi    uint32
	threshold uint8
}

type anchorVersion struct {
	at     uint32
	lo, hi uint32
}

type chainVersion struct {
	height  uint64
	chainID []byte
}

type timeline struct {
	roots      []rootVersion
	rootKeys   []state.KID
	anchorVers []anchorVersion
	anchorKeys []state.Anchor
	chains     []chainVersion
	cur        []state.Anchor
	start      []state.Anchor
	startAt    uint64
	nextRegen  int
	rootLast   uint64
	version    state.Control
	pubs       []op.PubKey
	raw        []byte
	ids        []regen.Anchor
}

func (o *origin) load(doc []byte, hash [32]byte) error {
	if o.ok && o.hash == hash {
		return nil
	}
	o.ok = false
	g, err := genesis.Parse(doc)
	if err != nil {
		return ErrGenesisDoc
	}
	o.chainID = []byte(g.ChainID)
	o.roots = o.roots[:0]
	for _, k := range g.RootKeys {
		p, err := k.PubKey()
		if err != nil {
			return ErrGenesisDoc
		}
		o.roots = append(o.roots, p)
	}
	o.anchors = o.anchors[:0]
	for _, a := range g.Anchors {
		var v op.ValidatorKey
		raw, err := hex.DecodeString(a.Validator)
		if err != nil || len(raw) != len(v) {
			return ErrGenesisDoc
		}
		copy(v[:], raw)
		p, err := a.Freshness.PubKey()
		if err != nil {
			return ErrGenesisDoc
		}
		o.anchors = append(o.anchors, op.Anchor{Validator: v, Freshness: p})
	}
	if len(o.chainID) == 0 || len(o.chainID) > op.MaxChainID || len(o.roots) == 0 || !authz.RootThreshold(g.Threshold, len(o.roots)) || len(o.anchors) == 0 {
		return ErrGenesisDoc
	}
	o.threshold, o.params, o.hash, o.ok = g.Threshold, g.Params, hash, true
	return nil
}

func (ix *Index) startTimeline() error {
	tl := &ix.tl
	tl.roots, tl.rootKeys, tl.anchorVers, tl.anchorKeys = tl.roots[:0], tl.rootKeys[:0], tl.anchorVers[:0], tl.anchorKeys[:0]
	tl.chains, tl.cur, tl.start = tl.chains[:0], tl.cur[:0], tl.start[:0]
	tl.startAt, tl.nextRegen, tl.rootLast, tl.version = 0, 0, 0, state.Control{}
	o := &ix.origin
	if ix.st.Params() != o.params {
		return ErrParamsDoc
	}
	for _, p := range o.roots {
		k, ok := ix.st.KeyByID(p.ID())
		if !ok || ix.st.Key(k).Role != state.RoleRoot || ix.introAt[k] != NoOp {
			return ErrGenesisDoc
		}
		ix.introAt[k] = 0
		tl.rootKeys = append(tl.rootKeys, k)
	}
	tl.roots = append(tl.roots, rootVersion{at: 0, lo: 0, hi: uint32(len(tl.rootKeys)), threshold: o.threshold})
	for _, a := range o.anchors {
		k, ok := ix.st.KeyByID(a.Freshness.ID())
		if !ok || ix.st.Key(k).Role != state.RoleFreshness || ix.introAt[k] != NoOp {
			return ErrGenesisDoc
		}
		ix.introAt[k] = 0
		tl.cur = append(tl.cur, state.Anchor{Validator: a.Validator, Freshness: k})
	}
	ix.pushAnchors(0)
	tl.chains = append(tl.chains, chainVersion{height: 0, chainID: o.chainID})
	return nil
}

func (ix *Index) pushAnchors(at uint32) {
	tl := &ix.tl
	lo := uint32(len(tl.anchorKeys))
	tl.anchorKeys = append(tl.anchorKeys, tl.cur...)
	tl.anchorVers = append(tl.anchorVers, anchorVersion{at: at, lo: lo, hi: uint32(len(tl.anchorKeys))})
}

func (ix *Index) chainID() []byte {
	return ix.tl.chains[len(ix.tl.chains)-1].chainID
}

func (ix *Index) regenBefore(h uint64) error {
	tl := &ix.tl
	for tl.nextRegen < len(ix.control.Regenesis) && ix.control.Regenesis[tl.nextRegen].Height < h {
		if err := ix.regenesis(&ix.control.Regenesis[tl.nextRegen]); err != nil {
			return fmt.Errorf("%w: Regenesis %d: %w", ErrTimeline, tl.nextRegen+1, err)
		}
		tl.nextRegen++
	}
	return nil
}

func (ix *Index) regenesis(e *RegenEntry) error {
	tl := &ix.tl
	r := e.Record
	if err := r.Check(uint64(tl.nextRegen), ix.chainID(), ix.lastTime); err != nil {
		return err
	}
	if r.AppVersion != tl.version.Version(ix.lastTime) && r.AppVersion != tl.version.Version(r.GenesisTime) {
		return regen.ErrVersion
	}
	keys, threshold := ix.RootAt(uint32(len(ix.ops)))
	tl.pubs, tl.raw = tl.pubs[:0], tl.raw[:0]
	for _, k := range keys {
		key := ix.st.Key(k)
		tl.raw = append(tl.raw, key.Raw()...)
	}
	at := 0
	for _, k := range keys {
		key := ix.st.Key(k)
		n := len(key.Raw())
		tl.pubs = append(tl.pubs, op.PubKey{Alg: key.Alg, Bytes: tl.raw[at : at+n : at+n]})
		at += n
	}
	if err := r.VerifyRootKeys(tl.pubs, threshold); err != nil {
		return err
	}
	tl.ids = tl.ids[:0]
	for _, a := range tl.cur {
		tl.ids = append(tl.ids, regen.Anchor{Validator: a.Validator, Freshness: ix.st.Key(a.Freshness).ID, Endpoint: a.Endpoint})
	}
	if err := r.AnchorsValid(tl.ids, func(id op.KeyID) bool {
		k, ok := ix.st.KeyByID(id)
		return ok && ix.introAt[k] != NoOp
	}, ix.st.Params().NetworkPrefix); err != nil {
		return err
	}
	pos := uint32(len(ix.ops))
	tl.cur = tl.cur[:0]
	for c := r.Anchors.Cursor(); c.Next(); {
		a := c.Anchor()
		k, ok := ix.st.KeyByID(a.Freshness.ID())
		if !ok || ix.st.Key(k).Role != state.RoleFreshness {
			return ErrTimeline
		}
		if ix.introAt[k] == NoOp {
			ix.introAt[k] = pos
		}
		tl.cur = append(tl.cur, state.Anchor{Validator: a.Validator, Freshness: k, Endpoint: a.Endpoint})
	}
	ix.pushAnchors(pos)
	tl.chains = append(tl.chains, chainVersion{height: e.Height, chainID: r.ChainID})
	tl.version = state.Control{AppVersion: r.AppVersion}
	return nil
}

func (ix *Index) upgrade(t uint64, b *op.Upgrade) error {
	v := &ix.tl.version
	if !authz.Upgrade(*v, t, b.Version, b.At) {
		return ErrTimeline
	}
	v.AppVersion, v.Next, v.At = v.Version(t), b.Version, b.At
	return nil
}

func (ix *Index) rootKeys(pos uint32, b *op.RootKeys) error {
	if !authz.RootThreshold(b.Threshold, b.Keys.Len()) {
		return ErrTimeline
	}
	tl := &ix.tl
	lo := uint32(len(tl.rootKeys))
	for c := b.Keys.Cursor(); c.Next(); {
		k, err := ix.introduce(c.PubKey().ID(), state.RoleRoot, 0, pos)
		if err != nil {
			return err
		}
		tl.rootKeys = append(tl.rootKeys, k)
	}
	tl.roots = append(tl.roots, rootVersion{at: pos + 1, lo: lo, hi: uint32(len(tl.rootKeys)), threshold: b.Threshold})
	return nil
}

func (ix *Index) anchorSet(pos uint32, h, t uint64, b *op.AnchorSet) error {
	tl := &ix.tl
	v1 := tl.version.Version(t) >= 1
	if tl.startAt == h && v1 {
		return ErrTimeline
	}
	if tl.startAt != h {
		tl.start, tl.startAt = append(tl.start[:0], tl.cur...), h
	}
	switch {
	case v1 && !authz.AnchorChange1(tl.cur, &b.Remove, b.Add.Len(), t):
		return ErrTimeline
	case !v1 && !authz.AnchorChange(tl.start, tl.cur, b.Remove.Len(), b.Add.Len()):
		return ErrTimeline
	}
	for c := b.Remove.Cursor(); c.Next(); {
		if !anchorPresent(tl.cur, c.ValidatorKey()) {
			return ErrTimeline
		}
	}
	for c := b.Add.Cursor(); c.Next(); {
		a := c.Anchor()
		v := a.Validator
		if a.HasEndpoint != v1 || anchorPresent(tl.cur, v) {
			return ErrTimeline
		}
		if v1 && (!authz.PublicAddress(&a.Endpoint.Addr, ix.st.Params().NetworkPrefix) || ix.endpointTaken(a.Endpoint, b)) {
			return ErrTimeline
		}
		for r := b.Remove.Cursor(); r.Next(); {
			if r.ValidatorKey() == v {
				return ErrTimeline
			}
		}
		same := 0
		for o := b.Add.Cursor(); o.Next(); {
			if o.Anchor().Validator == v {
				same++
			}
		}
		if same > 1 {
			return ErrTimeline
		}
	}
	n := 0
	for _, a := range tl.cur {
		gone := false
		for r := b.Remove.Cursor(); r.Next() && !gone; {
			gone = r.ValidatorKey() == a.Validator
		}
		if !gone {
			tl.cur[n] = a
			n++
		}
	}
	tl.cur = tl.cur[:n]
	for c := b.Add.Cursor(); c.Next(); {
		a := c.Anchor()
		k, err := ix.introduce(a.Freshness.ID(), state.RoleFreshness, 0, pos)
		if err != nil {
			return err
		}
		next := state.Anchor{Validator: a.Validator, Freshness: k}
		if v1 {
			next.Endpoint, next.Since = a.Endpoint, t
		}
		tl.cur = append(tl.cur, next)
	}
	ix.pushAnchors(pos + 1)
	return nil
}

func (ix *Index) endpointTaken(e op.Endpoint, b *op.AnchorSet) bool {
	for _, a := range ix.tl.cur {
		if a.Endpoint == e && !removedIn(b, a.Validator) {
			return true
		}
	}
	seen := 0
	for c := b.Add.Cursor(); c.Next(); {
		if a := c.Anchor(); a.HasEndpoint && a.Endpoint == e {
			seen++
		}
	}
	return seen > 1
}

func removedIn(b *op.AnchorSet, v op.ValidatorKey) bool {
	for r := b.Remove.Cursor(); r.Next(); {
		if r.ValidatorKey() == v {
			return true
		}
	}
	return false
}

func anchorPresent(set []state.Anchor, v op.ValidatorKey) bool {
	for _, a := range set {
		if a.Validator == v {
			return true
		}
	}
	return false
}

func (ix *Index) finishTimeline() error {
	if err := ix.regenBefore(ix.bounds.Height); err != nil {
		return err
	}
	c := ix.st.Control()
	keys, threshold := ix.RootAt(uint32(len(ix.ops)))
	switch {
	case ix.tl.nextRegen != len(ix.control.Regenesis),
		uint64(len(ix.control.Regenesis)) != c.Regenesis,
		ix.tl.version.AppVersion != c.AppVersion, ix.tl.version.Next != c.Next, ix.tl.version.At != c.At,
		!bytes.Equal(ix.chainID(), c.ChainID),
		!slices.Equal(keys, c.RootKeys), threshold != c.Threshold,
		!slices.Equal(ix.tl.cur, c.Anchors),
		ix.tl.rootLast > c.RootCounter:
		return ErrControlEnd
	}
	return nil
}

func (ix *Index) RootAt(p uint32) ([]state.KID, uint8) {
	vs := ix.tl.roots
	i, _ := slices.BinarySearchFunc(vs, p+1, func(v rootVersion, t uint32) int { return cmpU32(v.at, t) })
	v := vs[i-1]
	return ix.tl.rootKeys[v.lo:v.hi], v.threshold
}

func (ix *Index) AnchorsAt(p uint32) []state.Anchor {
	vs := ix.tl.anchorVers
	i, _ := slices.BinarySearchFunc(vs, p+1, func(v anchorVersion, t uint32) int { return cmpU32(v.at, t) })
	v := vs[i-1]
	return ix.tl.anchorKeys[v.lo:v.hi]
}

func (ix *Index) ChainIDAt(h uint64) []byte {
	vs := ix.tl.chains
	i := len(vs) - 1
	for i > 0 && vs[i].height >= h {
		i--
	}
	return vs[i].chainID
}

func cmpU32(a, b uint32) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
