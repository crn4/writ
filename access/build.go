package access

import (
	"cmp"
	"math"
	"slices"
	"sync/atomic"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const userGroup = 1 << 31

var generations atomic.Uint64

func member(key uint32, node state.FID) uint64 {
	return uint64(key)<<32 | uint64(node)
}

type route struct {
	node state.FID
	fact state.FID
}

type poolMember struct {
	pair  uint64
	until uint64
}

type Builder struct {
	paths    map[string]uint32
	pairs    []uint64
	pools    []poolMember
	nodeOnly []uint32
	used     []bool
	routes   []route
	keys     []uint32
	scratch  []op.Prefix
	unsort   []Rule
	at       []uint32
	sizes    [3]int
}

func NewBuilder() *Builder {
	return &Builder{paths: map[string]uint32{}}
}

func (b *Builder) pathKey(p []byte) (uint32, bool) {
	id, ok := b.paths[string(p)]
	if !ok {
		if len(b.paths) >= userGroup {
			return 0, false
		}
		id = uint32(len(b.paths))
		b.paths[string(p)] = id
	}
	return id, true
}

func userKey(subject state.KID) (uint32, bool) {
	return userGroup | uint32(subject), subject < userGroup
}

func (b *Builder) endKey(s *state.State, e *state.TagEnd) (uint32, bool) {
	if e.User {
		return userKey(e.Subject)
	}
	id, ok := b.paths[string(s.Bytes(e.Path))]
	return id, ok
}

func (b *Builder) Build(s *state.State, t uint64) *Table {
	n := s.Facts()
	tb := &Table{gen: generations.Add(1), t: t, until: math.MaxUint64, inForce: make([]bool, n), ruleAt: make([]uint32, n+1),
		groups: make([]bounds, 0, b.sizes[0]),
		ports:  make([]op.PortRange, 0, b.sizes[1]), prefixes: make([]op.Prefix, 0, b.sizes[2])}
	b.unsort = b.unsort[:0]
	b.pairs, b.routes, b.pools = b.pairs[:0], b.routes[:0], b.pools[:0]
	for i := range n {
		f := state.FID(i)
		fact := s.Fact(f)
		if fact.Kind == state.FactTag {
			b.tag(s, tb, f, fact.Basis, t)
			continue
		}
		if fact.Kind == state.FactPool || !s.FactInForce(f, t) {
			continue
		}
		tb.until = min(tb.until, s.Death(fact.Basis))
		switch fact.Kind {
		case state.FactNode:
			b.node(s, tb, f)
		case state.FactRoute:
			b.routes = append(b.routes, route{s.Attached(f).Node, f})
		}
	}
	b.groups(tb)
	slices.SortFunc(b.routes, func(x, y route) int { return cmp.Compare(x.node, y.node) })
	b.routed(s, tb)
	for i := range n {
		f := state.FID(i)
		if s.Fact(f).Kind == state.FactAllow && s.FactInForce(f, t) {
			b.allow(s, tb, f)
		}
	}
	b.poolsUntil(tb)
	for i := range b.unsort {
		tb.ruleAt[b.unsort[i].Dst+1]++
	}
	for i := range n {
		tb.ruleAt[i+1] += tb.ruleAt[i]
	}
	b.at = append(b.at[:0], tb.ruleAt[:n]...)
	tb.rules = make([]Rule, len(b.unsort))
	for _, r := range b.unsort {
		tb.rules[b.at[r.Dst]] = r
		b.at[r.Dst]++
	}
	b.sizes = [3]int{len(tb.groups), len(tb.ports), len(tb.prefixes)}
	return tb
}

func (b *Builder) node(s *state.State, tb *Table, f state.FID) {
	tb.inForce[f] = true
	node := s.Node(f)
	if node.LifetimeEnd != 0 {
		tb.until = min(tb.until, node.LifetimeEnd)
	}
	if node.Personal {
		if key, ok := userKey(node.Subject); ok {
			b.pairs = append(b.pairs, member(key, f))
		}
	}
}

func (b *Builder) tag(s *state.State, tb *Table, f state.FID, basis state.EID, t uint64) {
	if !s.FactLive(f, t) {
		return
	}
	a := s.Attached(f)
	pool := !tb.inForce[a.Node]
	if pool && (s.Fact(a.Node).Kind != state.FactPool || !s.HolderInForce(a.Node, t)) {
		return
	}
	key, ok := b.pathKey(s.Bytes(a.Path))
	if !pool {
		tb.until = min(tb.until, s.Death(basis))
	} else if ok {
		b.pools = append(b.pools, poolMember{member(key, a.Node), min(s.Death(basis), s.Death(s.Fact(a.Node).Basis))})
	}
	if ok {
		b.pairs = append(b.pairs, member(key, a.Node))
	}
}

func (b *Builder) poolsUntil(tb *Table) {
	for _, p := range b.pools {
		if g, ok := b.group(uint32(p.pair >> 32)); ok && b.used[g] {
			tb.until = min(tb.until, p.until)
		}
	}
}

func (b *Builder) routed(s *state.State, tb *Table) {
	for _, r := range b.routes {
		if len(tb.routes) == 0 || tb.routes[len(tb.routes)-1].node != r.node {
			tb.routes = append(tb.routes, routeSpan{r.node, bounds{uint32(len(tb.routed)), uint32(len(tb.routed))}})
		}
		prefixes, _ := op.ParsePrefixes(s.Bytes(s.Attached(r.fact).Prefixes))
		for c := prefixes.Cursor(); c.Next(); {
			tb.routed = append(tb.routed, c.Prefix())
		}
		tb.routes[len(tb.routes)-1].at.hi = uint32(len(tb.routed))
	}
}

func (b *Builder) groups(tb *Table) {
	slices.Sort(b.pairs)
	b.pairs = slices.Compact(b.pairs)
	b.keys = b.keys[:0]
	slices.SortFunc(b.pools, func(x, y poolMember) int { return cmp.Compare(x.pair, y.pair) })
	tb.members = make([]state.FID, len(b.pairs), len(b.pairs)+b.pooledNodes(tb))
	for i, p := range b.pairs {
		key := uint32(p >> 32)
		tb.members[i] = state.FID(p)
		if len(b.keys) == 0 || b.keys[len(b.keys)-1] != key {
			b.keys = append(b.keys, key)
			tb.groups = append(tb.groups, bounds{uint32(i), uint32(i)})
		}
		tb.groups[len(tb.groups)-1].hi++
	}
	b.nodeOnly = b.nodeOnly[:0]
	for g := range tb.groups {
		b.nodeOnly = append(b.nodeOnly, uint32(g))
	}
	for i, p := range b.pools {
		if i > 0 && b.pools[i-1].pair>>32 == p.pair>>32 {
			continue
		}
		g, _ := b.group(uint32(p.pair >> 32))
		b.nodeOnly[g] = uint32(len(tb.groups))
		lo := uint32(len(tb.members))
		for _, m := range tb.members[tb.groups[g].lo:tb.groups[g].hi] {
			if tb.inForce[m] {
				tb.members = append(tb.members, m)
			}
		}
		tb.groups = append(tb.groups, bounds{lo, uint32(len(tb.members))})
	}
	b.used = slices.Grow(b.used[:0], len(tb.groups))[:len(tb.groups)]
	clear(b.used)
}

func (b *Builder) pooledNodes(tb *Table) int {
	if len(b.pools) == 0 {
		return 0
	}
	n, j := 0, 0
	for _, p := range b.pairs {
		for j < len(b.pools) && b.pools[j].pair>>32 < p>>32 {
			j++
		}
		if j < len(b.pools) && b.pools[j].pair>>32 == p>>32 && tb.inForce[state.FID(p)] {
			n++
		}
	}
	return n
}

func (b *Builder) group(key uint32) (uint32, bool) {
	g, ok := slices.BinarySearch(b.keys, key)
	return uint32(g), ok
}

func (b *Builder) allow(s *state.State, tb *Table, f state.FID) {
	a := s.Allow(f)
	srcKey, ok := b.endKey(s, &a.Source)
	if !ok {
		return
	}
	dstKey, ok := b.endKey(s, &a.Destination)
	if !ok {
		return
	}
	src, ok := b.group(srcKey)
	if !ok {
		return
	}
	dst, ok := b.group(dstKey)
	if !ok {
		return
	}
	author := s.Fact(f).Author
	ports := tb.addPorts(s.Bytes(a.Ports))
	allowed, _ := op.ParsePrefixes(s.Bytes(a.Prefixes))
	g := tb.groups[b.nodeOnly[dst]]
	for _, node := range tb.members[g.lo:g.hi] {
		r := Rule{Allow: f, Dst: node, src: src, ports: ports}
		if n := s.Node(node); n.Personal {
			if author == state.NoKey || s.Subject(author) != n.Subject {
				continue
			}
			r.src = b.nodeOnly[src]
		}
		if allowed.Len() > 0 {
			if r.prefixes = b.reach(s, tb, node, allowed); r.prefixes.hi == r.prefixes.lo {
				continue
			}
		}
		b.unsort = append(b.unsort, r)
		b.used[r.src] = true
	}
}

func (tb *Table) addPorts(raw []byte) bounds {
	lo := uint32(len(tb.ports))
	ranges, _ := op.ParsePortRanges(raw)
	for c := ranges.Cursor(); c.Next(); {
		tb.ports = append(tb.ports, c.PortRange())
	}
	return bounds{lo, uint32(len(tb.ports))}
}

func (b *Builder) reach(s *state.State, tb *Table, node state.FID, allowed op.Prefixes) bounds {
	b.scratch = b.scratch[:0]
	i, _ := slices.BinarySearchFunc(b.routes, node, func(r route, n state.FID) int { return cmp.Compare(r.node, n) })
	for ; i < len(b.routes) && b.routes[i].node == node; i++ {
		routed, _ := op.ParsePrefixes(s.Bytes(s.Attached(b.routes[i].fact).Prefixes))
		for rc := routed.Cursor(); rc.Next(); {
			rp := rc.Prefix()
			for ac := allowed.Cursor(); ac.Next(); {
				ap := ac.Prefix()
				if p, ok := Overlap(&rp, &ap); ok {
					b.scratch = append(b.scratch, p)
				}
			}
		}
	}
	slices.SortFunc(b.scratch, comparePrefix)
	b.scratch = slices.Compact(b.scratch)
	lo := uint32(len(tb.prefixes))
	tb.prefixes = append(tb.prefixes, b.scratch...)
	return bounds{lo, uint32(len(tb.prefixes))}
}
