package daemon

import (
	"github.com/crn4/writ/agent/gate"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type Chooser interface {
	Choice() ([]dataplane.Choice, uint64)
}

type Ledger struct {
	l      *ledger.Ledger
	node   op.KeyID
	ttl    uint32
	choice Chooser
	table  uint64
	chosen uint64
	gen    uint64
}

func NewLedger(l *ledger.Ledger, node op.KeyID, ttl uint32, choice Chooser) (*Ledger, error) {
	if l == nil || node == (op.KeyID{}) || ttl == 0 || choice == nil {
		return nil, ErrConfig
	}
	return &Ledger{l: l, node: node, ttl: ttl, choice: choice}, nil
}

func (s *Ledger) Height() uint64 { return s.l.Height() }

func (s *Ledger) Anchors() ([]fresh.Anchor, error) { return gate.Anchors(s.l.State()) }

func (s *Ledger) Generation() uint64 {
	_, chosen := s.choice.Choice()
	if table := s.l.Chain().Table().Generation(); table != s.table || chosen != s.chosen {
		s.table, s.chosen = table, chosen
		s.gen++
	}
	return s.gen
}

type Plan struct {
	Config *dataplane.Config
	Policy filter.Policy
	Names  *dns.Table
	Routes []op.Prefix
	Choice []dataplane.Choice
	Chosen []dataplane.ChoiceState
}

type Installer interface {
	Apply(c *dataplane.Config, p filter.Policy) error
	Stale()
}

type Install struct{ Installer }

func (t Install) Apply(v Plan) (int, error) {
	return len(v.Config.Peers), t.Installer.Apply(v.Config, v.Policy)
}

func (s *Ledger) Plan() (Plan, error) {
	st, tbl := s.l.State(), s.l.Chain().Table()
	kid, ok := st.KeyByID(s.node)
	if !ok || st.Key(kid).Role != state.RoleNode {
		return Plan{}, ErrNotEnrolled
	}
	choice, _ := s.choice.Choice()
	c, err := dataplane.Build(st, tbl, state.FID(st.Key(kid).Owner), choice)
	if err != nil {
		return Plan{}, err
	}
	return Plan{c, tbl, dns.Build(st, c, s.ttl), tbl.Routes(c.Self), choice, c.Explain(st, tbl, choice)}, nil
}
