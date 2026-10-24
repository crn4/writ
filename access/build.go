package access

import (
	"cmp"
	"slices"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const userGroup = 1 << 32

type member struct {
	key  uint64
	node state.FID
}

type route struct {
	node state.FID
	fact state.FID
}

type Builder struct {
	paths   map[string]uint32
	pairs   []member
	routes  []route
	keys    []uint64
	scratch []op.Prefix
	sizes   [4]int
}

func NewBuilder() *Builder {
	return &Builder{paths: map[string]uint32{}}
}

func (b *Builder) pathKey(p []byte) uint64 {
	id, ok := b.paths[string(p)]
	if !ok {
		id = uint32(len(b.paths))
		b.paths[string(p)] = id
	}
	return uint64(id)
}

func (b *Builder) endKey(s *state.State, e *state.TagEnd) (uint64, bool) {
	if e.User {
		return userGroup | uint64(e.Subject), true
	}
	id, ok := b.paths[string(s.Bytes(e.Path))]
	return uint64(id), ok
}

func (b *Builder) Build(s *state.State, t uint64) *Table {
	n := s.Facts()
	tb := &Table{t: t, inForce: make([]bool, n), ruleAt: make([]uint32, n+1),
		groups: make([]bounds, 0, b.sizes[0]), rules: make([]Rule, 0, b.sizes[1]),
		ports: make([]op.PortRange, 0, b.sizes[2]), prefixes: make([]op.Prefix, 0, b.sizes[3])}
	b.pairs, b.routes = b.pairs[:0], b.routes[:0]
	for i := range n {
		f := state.FID(i)
		if !s.FactInForce(f, t) {
			continue
		}
		switch s.Fact(f).Kind {
		case state.FactNode:
			tb.inForce[f] = true
			if node := s.Node(f); node.Personal {
				b.pairs = append(b.pairs, member{userGroup | uint64(node.Subject), f})
			}
		case state.FactTag:
			a := s.Attached(f)
			b.pairs = append(b.pairs, member{b.pathKey(s.Bytes(a.Path)), a.Node})
		case state.FactRoute:
			b.routes = append(b.routes, route{s.Attached(f).Node, f})
		}
	}
	b.groups(tb)
	slices.SortFunc(b.routes, func(x, y route) int { return cmp.Compare(x.node, y.node) })
	for i := range n {
		f := state.FID(i)
		if s.Fact(f).Kind == state.FactAllow && s.FactInForce(f, t) {
			b.allow(s, tb, f)
		}
	}
	slices.SortStableFunc(tb.rules, func(x, y Rule) int { return cmp.Compare(x.Dst, y.Dst) })
	for i := range tb.rules {
		tb.ruleAt[tb.rules[i].Dst+1]++
	}
	for i := range n {
		tb.ruleAt[i+1] += tb.ruleAt[i]
	}
	b.sizes = [4]int{len(tb.groups), len(tb.rules), len(tb.ports), len(tb.prefixes)}
	return tb
}

func (b *Builder) groups(tb *Table) {
	slices.SortFunc(b.pairs, func(x, y member) int {
		if c := cmp.Compare(x.key, y.key); c != 0 {
			return c
		}
		return cmp.Compare(x.node, y.node)
	})
	b.pairs = slices.Compact(b.pairs)
	b.keys = b.keys[:0]
	tb.members = make([]state.FID, len(b.pairs))
	for i, p := range b.pairs {
		tb.members[i] = p.node
		if len(b.keys) == 0 || b.keys[len(b.keys)-1] != p.key {
			b.keys = append(b.keys, p.key)
			tb.groups = append(tb.groups, bounds{uint32(i), uint32(i)})
		}
		tb.groups[len(tb.groups)-1].hi++
	}
}

func (b *Builder) group(key uint64) (uint32, bool) {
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
	g := tb.groups[dst]
	for _, node := range tb.members[g.lo:g.hi] {
		if n := s.Node(node); n.Personal && (author == state.NoKey || s.Subject(author) != n.Subject) {
			continue
		}
		r := Rule{Allow: f, Dst: node, src: src, ports: ports}
		if allowed.Len() > 0 {
			if r.prefixes = b.reach(s, tb, node, allowed); r.prefixes.hi == r.prefixes.lo {
				continue
			}
		}
		tb.rules = append(tb.rules, r)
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
				if p, ok := overlap(&rp, &ap); ok {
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
