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

type Ledger struct {
	l    *ledger.Ledger
	node op.KeyID
	ttl  uint32
}

func NewLedger(l *ledger.Ledger, node op.KeyID, ttl uint32) (*Ledger, error) {
	if l == nil || node == (op.KeyID{}) || ttl == 0 {
		return nil, ErrConfig
	}
	return &Ledger{l: l, node: node, ttl: ttl}, nil
}

func (s *Ledger) Height() uint64 { return s.l.Height() }

func (s *Ledger) Anchors() ([]fresh.Anchor, error) { return gate.Anchors(s.l.State()) }

func (s *Ledger) Generation() uint64 { return s.l.Chain().Table().Generation() }

type Plan struct {
	Config *dataplane.Config
	Policy filter.Policy
	Names  *dns.Table
	Routes []op.Prefix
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
	c, err := dataplane.Build(st, tbl, state.FID(st.Key(kid).Owner))
	if err != nil {
		return Plan{}, err
	}
	return Plan{c, tbl, dns.Build(st, c, s.ttl), tbl.Routes(c.Self)}, nil
}
