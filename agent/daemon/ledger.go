package daemon

import (
	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type Ledger struct {
	l    *ledger.Ledger
	node op.KeyID
}

func NewLedger(l *ledger.Ledger, node op.KeyID) (*Ledger, error) {
	if l == nil || node == (op.KeyID{}) {
		return nil, ErrConfig
	}
	return &Ledger{l: l, node: node}, nil
}

func (s *Ledger) Height() uint64 { return s.l.Height() }

func (s *Ledger) Anchors() ([]fresh.Anchor, error) { return gate.Anchors(s.l.State()) }

func (s *Ledger) Generation() uint64 { return s.l.Chain().Table().Generation() }

func (s *Ledger) Plan() (*dataplane.Config, filter.Policy, error) {
	st, tbl := s.l.State(), s.l.Chain().Table()
	kid, ok := st.KeyByID(s.node)
	if !ok || st.Key(kid).Role != state.RoleNode {
		return nil, nil, ErrNotEnrolled
	}
	c, err := dataplane.Build(st, tbl, state.FID(st.Key(kid).Owner))
	return c, tbl, err
}
