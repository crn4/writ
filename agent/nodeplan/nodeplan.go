package nodeplan

import (
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/members"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func FilterConfig(c *config.Filter) filter.Config {
	return filter.Config{Capacity: c.Capacity, PerPeer: c.PerPeer, IdleTCP: time.Duration(c.IdleTCP), IdleTCPClosed: time.Duration(c.IdleTCPClosed),
		IdleUDP: time.Duration(c.IdleUDP), IdleICMP: time.Duration(c.IdleICMP), Fragments: c.Frags, FragPeer: c.FragPeer, FragIdle: time.Duration(c.FragIdle)}
}

type Chooser interface {
	Choice() ([]dataplane.Choice, uint64)
}

type Members interface {
	Generation() uint64
	Attach(v members.View) *dataplane.Config
}

type Ledger struct {
	l       *ledger.Ledger
	members Members
	joined  uint64
	node    op.KeyID
	ttl     uint32
	choice  Chooser
	table   uint64
	chosen  uint64
	rules   uint64
	gen     uint64
}

func NewLedger(l *ledger.Ledger, node op.KeyID, ttl uint32, choice Chooser) (*Ledger, error) {
	if l == nil || node == (op.KeyID{}) || ttl == 0 || choice == nil {
		return nil, daemon.ErrConfig
	}
	return &Ledger{l: l, node: node, ttl: ttl, choice: choice}, nil
}

func (s *Ledger) SetMembers(m Members) { s.members = m }

func (s *Ledger) Height() uint64 { return s.l.Height() }

func (s *Ledger) Anchors() ([]fresh.Anchor, error) { return gate.Anchors(s.l.State()) }

func (s *Ledger) Generation() uint64 {
	_, chosen := s.choice.Choice()
	joined := uint64(0)
	if s.members != nil {
		joined = s.members.Generation()
	}
	if table, rules := s.l.Chain().Table().Generation(), s.l.Version(); table != s.table || chosen != s.chosen || joined != s.joined || rules != s.rules {
		s.table, s.chosen, s.joined, s.rules = table, chosen, joined, rules
		s.gen++
	}
	return s.gen
}

type Plan struct {
	Config   *dataplane.Config
	Policy   filter.Policy
	Names    *dns.Table
	Routes   []op.Prefix
	Choice   []dataplane.Choice
	Chosen   []dataplane.ChoiceState
	Protocol uint64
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
		return Plan{}, daemon.ErrNotEnrolled
	}
	choice, _ := s.choice.Choice()
	self := state.FID(st.Key(kid).Owner)
	c, err := dataplane.Build(st, tbl, self, choice)
	if err != nil {
		return Plan{}, err
	}
	if s.members != nil {
		c = s.members.Attach(members.View{State: st, Table: tbl, Self: self, Base: c})
	}
	return Plan{Config: c, Policy: tbl, Names: dns.Build(st, c, s.ttl), Routes: tbl.Routes(c.Self), Choice: choice, Chosen: c.Explain(st, tbl, choice), Protocol: s.l.Version()}, nil
}
