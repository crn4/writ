package access

import (
	"bytes"
	"cmp"
	"slices"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type Rule struct {
	Allow    state.FID
	Dst      state.FID
	src      uint32
	ports    bounds
	prefixes bounds
}

type bounds struct{ lo, hi uint32 }

type Table struct {
	gen      uint64
	t        uint64
	until    uint64
	inForce  []bool
	members  []state.FID
	groups   []bounds
	rules    []Rule
	ruleAt   []uint32
	ports    []op.PortRange
	prefixes []op.Prefix
	routed   []op.Prefix
	routes   []routeSpan
}

type routeSpan struct {
	node state.FID
	at   bounds
}

func (t *Table) Generation() uint64 { return t.gen }

func (t *Table) Time() uint64 { return t.t }

func (t *Table) ValidUntil() uint64 { return t.until }

func (t *Table) At(now uint64) *Table {
	c := *t
	c.t = now
	return &c
}

func (t *Table) InForce(n state.FID) bool {
	return int(n) < len(t.inForce) && t.inForce[n]
}

func (t *Table) Rules(dst state.FID) []Rule {
	if int(dst) >= len(t.inForce) {
		return nil
	}
	return t.rules[t.ruleAt[dst]:t.ruleAt[dst+1]]
}

func (t *Table) Sources(r *Rule) []state.FID {
	g := t.groups[r.src]
	return t.members[g.lo:g.hi]
}

func (t *Table) Ports(r *Rule) []op.PortRange {
	return t.ports[r.ports.lo:r.ports.hi]
}

func (t *Table) Prefixes(r *Rule) []op.Prefix {
	return t.prefixes[r.prefixes.lo:r.prefixes.hi]
}

func (t *Table) Routes(node state.FID) []op.Prefix {
	i, ok := slices.BinarySearchFunc(t.routes, node, func(r routeSpan, n state.FID) int { return cmp.Compare(r.node, n) })
	if !ok {
		return nil
	}
	return t.routed[t.routes[i].at.lo:t.routes[i].at.hi]
}

func (t *Table) Gateway(r *Rule) bool {
	return r.prefixes.hi > r.prefixes.lo
}

func (t *Table) From(r *Rule, src state.FID) bool {
	_, ok := slices.BinarySearch(t.Sources(r), src)
	return ok && src != r.Dst
}

func (t *Table) Linked(a, b state.FID) bool {
	return a != b && t.InForce(a) && t.InForce(b) && (t.reaches(a, b) || t.reaches(b, a))
}

func (t *Table) PoolLinked(pool, node state.FID) bool {
	return !t.InForce(pool) && t.InForce(node) && t.reaches(pool, node)
}

func (t *Table) reaches(src, dst state.FID) bool {
	rules := t.Rules(dst)
	for i := range rules {
		if t.From(&rules[i], src) {
			return true
		}
	}
	return false
}

func (t *Table) Permitted(src, dst state.FID, proto uint8, port uint16) bool {
	rules := t.Rules(dst)
	for i := range rules {
		r := &rules[i]
		if !t.Gateway(r) && portIn(t.Ports(r), proto, port) && t.From(r, src) {
			return true
		}
	}
	return false
}

func (t *Table) PermittedVia(src, gateway state.FID, addr *[16]byte, size uint8, proto uint8, port uint16) bool {
	rules := t.Rules(gateway)
	for i := range rules {
		r := &rules[i]
		if t.Gateway(r) && prefixIn(t.Prefixes(r), addr, size) && portIn(t.Ports(r), proto, port) && t.From(r, src) {
			return true
		}
	}
	return false
}

func portIn(ranges []op.PortRange, proto uint8, port uint16) bool {
	for _, r := range ranges {
		if r.Proto == proto && (r.High == 0 || r.Low <= port && port <= r.High) {
			return true
		}
	}
	return false
}

func prefixIn(prefixes []op.Prefix, addr *[16]byte, size uint8) bool {
	for i := range prefixes {
		if prefixes[i].Size == size && contains(&prefixes[i], addr) {
			return true
		}
	}
	return false
}

func contains(p *op.Prefix, addr *[16]byte) bool {
	full, rest := p.Bits/8, p.Bits%8
	if !bytes.Equal(p.Addr[:full], addr[:full]) {
		return false
	}
	return rest == 0 || (p.Addr[full]^addr[full])&(0xff<<(8-rest)) == 0
}

func Overlap(a, b *op.Prefix) (op.Prefix, bool) {
	if a.Size != b.Size {
		return op.Prefix{}, false
	}
	if a.Bits > b.Bits {
		a, b = b, a
	}
	return *b, contains(a, &b.Addr)
}

func comparePrefix(a, b op.Prefix) int {
	if c := cmp.Compare(a.Size, b.Size); c != 0 {
		return c
	}
	for i := range a.Addr {
		if c := cmp.Compare(a.Addr[i], b.Addr[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(a.Bits, b.Bits)
}
