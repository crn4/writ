package snapshot

import "github.com/crn4/writ/state"

type EventKind uint8

const (
	EvCreate EventKind = iota + 1
	EvExtend
	EvAdopt
	EvRevoke
	EvRotate
)

type Event struct {
	Value uint64
	Op    uint32
	Ref   uint32
	Aux   uint32
	Kind  EventKind
}

type rawEvent struct {
	rec uint32
	ev  Event
}

type table struct {
	start  []uint32
	pos    []uint32
	events []Event
	raw    []rawEvent
}

func (t *table) reset() {
	t.raw = t.raw[:0]
}

func (t *table) add(rec uint32, ev Event) {
	t.raw = append(t.raw, rawEvent{rec: rec, ev: ev})
}

func (t *table) build(n int) {
	t.start = grow(t.start, n+1)
	t.pos = grow(t.pos, n)
	clear(t.start)
	for i := range t.raw {
		t.start[t.raw[i].rec+1]++
	}
	for i := 1; i <= n; i++ {
		t.start[i] += t.start[i-1]
	}
	copy(t.pos, t.start[:n])
	t.events = growEvents(t.events, len(t.raw))
	for i := range t.raw {
		r := &t.raw[i]
		t.events[t.pos[r.rec]] = r.ev
		t.pos[r.rec]++
	}
}

func (t *table) of(rec uint32) []Event {
	if int(rec)+1 >= len(t.start) {
		return nil
	}
	return t.events[t.start[rec]:t.start[rec+1]]
}

func grow(s []uint32, n int) []uint32 {
	if cap(s) < n {
		return make([]uint32, n)
	}
	return s[:n]
}

func growEvents(s []Event, n int) []Event {
	if cap(s) < n {
		return make([]Event, n)
	}
	return s[:n]
}

func (ix *Index) EraEvents(e state.EID) []Event {
	return ix.eras.of(uint32(e))
}

func (ix *Index) FactEvents(f state.FID) []Event {
	return ix.facts.of(uint32(f))
}

func (ix *Index) SubjectEvents(s state.KID) []Event {
	return ix.subjects.of(uint32(s))
}

func (ix *Index) Grant(e state.EID) (uint32, bool) {
	for _, ev := range ix.EraEvents(e) {
		if ev.Kind == EvCreate {
			return ev.Op, true
		}
	}
	return NoOp, false
}

func (ix *Index) GrantSubject(e state.EID, p uint32) (state.KID, bool) {
	for _, ev := range ix.EraEvents(e) {
		if ev.Op >= p {
			break
		}
		if ev.Kind == EvCreate {
			return state.KID(ev.Aux), true
		}
	}
	return state.NoKey, false
}

func (ix *Index) TermAt(e state.EID, p uint32) (uint64, bool) {
	term, ok := uint64(0), false
	for _, ev := range ix.EraEvents(e) {
		if ev.Op >= p {
			break
		}
		if ev.Kind == EvCreate || ev.Kind == EvExtend {
			term, ok = max(term, ev.Value), true
		}
	}
	return term, ok
}

func (ix *Index) IssuerAt(e state.EID, p uint32) (state.EID, state.KID, bool) {
	issuer, author, ok := state.NoEra, state.NoKey, false
	for _, ev := range ix.EraEvents(e) {
		if ev.Op >= p {
			break
		}
		if ev.Kind == EvCreate || ev.Kind == EvAdopt {
			issuer, author, ok = state.EID(ev.Ref), ix.ops[ev.Op].Subject, true
		}
	}
	return issuer, author, ok
}

func (ix *Index) EraRevokes(e state.EID, p uint32, yield func(op uint32) bool) {
	for _, ev := range ix.EraEvents(e) {
		if ev.Op >= p {
			return
		}
		if ev.Kind == EvRevoke && !yield(ev.Op) {
			return
		}
	}
}

func (ix *Index) SubjectRevokes(s state.KID, p uint32, yield func(op uint32) bool) {
	for _, ev := range ix.SubjectEvents(s) {
		if ev.Op >= p {
			return
		}
		if ev.Kind == EvRevoke && !yield(ev.Op) {
			return
		}
	}
}

func (ix *Index) Created(f state.FID) (uint32, bool) {
	for _, ev := range ix.FactEvents(f) {
		if ev.Kind == EvCreate {
			return ev.Op, true
		}
	}
	return NoOp, false
}

func (ix *Index) InviteOf(f state.FID) (state.FID, bool) {
	for _, ev := range ix.FactEvents(f) {
		if ev.Kind == EvCreate && state.FID(ev.Aux) != state.NoFact {
			return state.FID(ev.Aux), true
		}
	}
	return state.NoFact, false
}

func (ix *Index) inviteOrigin(inv state.FID) (state.EID, state.KID, bool) {
	at, ok := ix.Created(inv)
	if !ok {
		return state.NoEra, state.NoKey, false
	}
	o := &ix.ops[at]
	return o.Era, o.Subject, true
}

func (ix *Index) BasisAt(f state.FID, p uint32) (state.EID, state.KID, bool) {
	basis, author, ok := state.NoEra, state.NoKey, false
	for _, ev := range ix.FactEvents(f) {
		if ev.Op >= p {
			break
		}
		switch {
		case ev.Kind == EvCreate && state.FID(ev.Aux) != state.NoFact:
			basis, author, ok = ix.inviteOrigin(state.FID(ev.Aux))
		case ev.Kind == EvCreate || ev.Kind == EvAdopt:
			basis, author, ok = state.EID(ev.Ref), ix.ops[ev.Op].Subject, true
		}
	}
	return basis, author, ok
}

func (ix *Index) KeyAt(s state.KID, p uint32) (state.KID, bool) {
	key, ok := state.NoKey, false
	for _, ev := range ix.SubjectEvents(s) {
		if ev.Op >= p {
			break
		}
		switch {
		case ev.Kind == EvCreate && !ok:
			key, ok = state.KID(ev.Aux), true
		case ev.Kind == EvRotate && ok:
			key = state.KID(ev.Aux)
		}
	}
	return key, ok
}

func (ix *Index) Introduced(k state.KID) uint32 {
	if int(k) >= len(ix.introAt) {
		return NoOp
	}
	return ix.introAt[k]
}

func (ix *Index) KeyFreeAt(k state.KID, p uint32) bool {
	return ix.Introduced(k) > p
}
