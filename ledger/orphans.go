package ledger

import (
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type Orphan struct {
	Era        bool
	Kind       state.FactKind
	Author     op.KeyID
	Counter    uint64
	Index      uint32
	Subject    []byte
	Node       op.KeyID
	Introduced Included
	Known      bool
	OrphanAt   uint64
	RemovedAt  uint64
	RevokedAt  uint64
}

func keyID(s *state.State, k state.KID) op.KeyID {
	if k == state.NoKey {
		return op.KeyID{}
	}
	return s.Key(k).ID
}

func revokedAt(s *state.State, subject state.KID) uint64 {
	if subject == state.NoKey {
		return 0
	}
	return s.Key(subject).RevokedAt
}

func label(s *state.State, subject state.KID) []byte {
	if subject == state.NoKey {
		return nil
	}
	return s.Bytes(s.Key(subject).Label)
}

func (l *Ledger) Orphans() []Orphan {
	return l.orphans(l.s, l.time)
}

func (l *Ledger) OrphansAfter(revokes [][]byte) []Orphan {
	s := l.s.Rebuilt()
	t := l.time + 1
	f := fold.New(s, l.v)
	if f.Block(revokes, t, make([]error, len(revokes))) != nil {
		return l.orphans(l.s, l.time)
	}
	return l.orphans(s, t)
}

func (l *Ledger) orphans(s *state.State, t uint64) []Orphan {
	window := s.Params().OrphanWindow
	var out []Orphan
	for e := range state.EID(s.EraCount()) {
		if !s.EraOrphan(e, t) {
			continue
		}
		era := s.Era(e)
		o := Orphan{Era: true, Author: keyID(s, era.RefAuthor), Counter: era.RefCounter, Subject: label(s, era.Subject),
			RevokedAt: revokedAt(s, era.Author)}
		o.OrphanAt = s.Death(e)
		o.RemovedAt = o.OrphanAt + window
		o.Introduced, o.Known = l.Included(o.Author, o.Counter)
		o.Known = o.Known && !o.Introduced.Carried
		out = append(out, o)
	}
	for f := range state.FID(s.FactCount()) {
		if !s.FactOrphan(f, t) {
			continue
		}
		fact := s.Fact(f)
		o := Orphan{Kind: fact.Kind, Author: keyID(s, fact.RefAuthor), Counter: fact.RefCounter, Index: fact.RefIndex,
			Subject: label(s, fact.Author), RevokedAt: revokedAt(s, fact.Author)}
		o.OrphanAt = s.Death(fact.Basis)
		o.RemovedAt = o.OrphanAt + window
		switch fact.Kind {
		case state.FactNode:
			o.Node = s.Key(s.Node(f).Key).ID
			o.RemovedAt = min(o.RemovedAt, s.NodeRemoval(f))
		case state.FactPool:
			o.Node = s.Key(s.Pool(f).Key).ID
			o.RemovedAt = min(o.RemovedAt, s.NodeRemoval(f))
		case state.FactTag, state.FactRoute:
			o.RemovedAt = min(o.RemovedAt, s.NodeRemoval(s.Attached(f).Node))
		}
		o.Introduced, o.Known = l.Included(o.Author, o.Counter)
		o.Known = o.Known && !o.Introduced.Carried
		out = append(out, o)
	}
	return out
}
