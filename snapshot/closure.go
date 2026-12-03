package snapshot

import (
	"github.com/crn4/writ/state"
)

type bitset []uint64

func growBits(b bitset, n int) bitset {
	w := (n + 63) >> 6
	if cap(b) < w {
		return make(bitset, w)
	}
	b = b[:w]
	clear(b)
	return b
}

func (b bitset) has(i uint32) bool {
	return b[i>>6]&(1<<(i&63)) != 0
}

func (b bitset) set(i uint32) bool {
	w, m := i>>6, uint64(1)<<(i&63)
	if b[w]&m != 0 {
		return false
	}
	b[w] |= m
	return true
}

func addSat(a, b uint64) uint64 {
	if a > ^uint64(0)-b {
		return ^uint64(0)
	}
	return a + b
}

type closure struct {
	ix       *Index
	st       *state.State
	eras     bitset
	facts    bitset
	need     bitset
	subjects bitset
	carried  bitset
	eraQ     []state.EID
	factQ    []state.FID
}

func (c *closure) reset(ix *Index, st *state.State) {
	c.ix, c.st = ix, st
	c.eras = growBits(c.eras, st.EraCount())
	c.need = growBits(c.need, st.EraCount())
	c.facts = growBits(c.facts, st.FactCount())
	c.subjects = growBits(c.subjects, st.KeyCount())
	c.carried = growBits(c.carried, ix.Len())
	c.eraQ, c.factQ = c.eraQ[:0], c.factQ[:0]
}

func (c *closure) checked(t uint64) {
	st := c.st
	w := st.Params().OrphanWindow
	for i := range st.EraCount() {
		e := state.EID(i)
		if !st.OwnAlive(e, t) {
			continue
		}
		if st.Alive(e, t) {
			c.era(e)
		} else if t < addSat(st.Death(e), w) {
			c.era(e)
			c.orphan(st.Era(e).Issuer)
		}
	}
	for i := range st.FactCount() {
		f := state.FID(i)
		fact := st.Fact(f)
		if fact.GoneAt != 0 {
			continue
		}
		if st.Alive(fact.Basis, t) {
			c.fact(f)
		} else if t < addSat(st.Death(fact.Basis), w) {
			c.fact(f)
			c.orphan(fact.Basis)
		}
	}
	for i := range st.KeyCount() {
		k := state.KID(i)
		if st.Key(k).Role != state.RoleSubject {
			continue
		}
		if p := c.ix.Introduced(k); p != NoOp {
			c.era(state.EID(c.ix.Op(p - 1).First))
		}
	}
}

func (c *closure) orphan(x state.EID) {
	if x == state.NoEra {
		return
	}
	c.needEra(x)
	c.needEra(c.st.Era(x).Issuer)
}

func (c *closure) run() {
	for {
		if n := len(c.eraQ); n > 0 {
			e := c.eraQ[n-1]
			c.eraQ = c.eraQ[:n-1]
			c.visitEra(e)
			continue
		}
		n := len(c.factQ)
		if n == 0 {
			return
		}
		f := c.factQ[n-1]
		c.factQ = c.factQ[:n-1]
		c.visitFact(f)
	}
}

func (c *closure) era(e state.EID) {
	if e != state.NoEra && c.eras.set(uint32(e)) {
		c.eraQ = append(c.eraQ, e)
	}
}

func (c *closure) fact(f state.FID) {
	if f != state.NoFact && c.facts.set(uint32(f)) {
		c.factQ = append(c.factQ, f)
	}
}

func (c *closure) visitEra(e state.EID) {
	era := c.st.Era(e)
	c.era(era.Issuer)
	for _, ev := range c.ix.EraEvents(e) {
		switch ev.Kind {
		case EvCreate, EvExtend:
			c.carry(ev.Op)
		case EvAdopt:
			c.carry(ev.Op)
			prev, _, _ := c.ix.IssuerAt(e, ev.Op)
			c.prev(prev, ev.Op)
		}
	}
}

func (c *closure) visitFact(f state.FID) {
	fact := c.st.Fact(f)
	c.era(fact.Basis)
	if fact.Kind == state.FactTag || fact.Kind == state.FactRoute {
		c.fact(c.st.Attached(f).Node)
	}
	for _, ev := range c.ix.FactEvents(f) {
		switch ev.Kind {
		case EvCreate:
			c.carry(ev.Op)
		case EvAdopt:
			c.carry(ev.Op)
			prev, _, _ := c.ix.BasisAt(f, ev.Op)
			c.prev(prev, ev.Op)
		}
	}
}

func (c *closure) carry(p uint32) {
	if c.carried.set(p) {
		c.author(p)
	}
}

func (c *closure) author(p uint32) {
	e := c.ix.Op(p).Era
	c.era(e)
	issuer, _, _ := c.ix.IssuerAt(e, p)
	c.era(issuer)
}

func (c *closure) prev(prev state.EID, p uint32) {
	if prev == state.NoEra {
		return
	}
	c.needEra(prev)
	issuer, _, _ := c.ix.IssuerAt(prev, p)
	c.needEra(issuer)
}

func (c *closure) needEra(x state.EID) {
	if x == state.NoEra || !c.need.set(uint32(x)) {
		return
	}
	c.era(x)
	for _, ev := range c.ix.EraEvents(x) {
		switch ev.Kind {
		case EvRevoke:
			c.carry(ev.Op)
		case EvCreate:
			c.subjectRevokes(state.KID(ev.Aux))
		}
	}
}

func (c *closure) subjectRevokes(s state.KID) {
	if !c.subjects.set(uint32(s)) {
		return
	}
	for _, ev := range c.ix.SubjectEvents(s) {
		if ev.Kind == EvRevoke {
			c.carry(ev.Op)
		}
	}
}
