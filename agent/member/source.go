package member

import (
	"bytes"
	"errors"
	"time"

	"github.com/crn4/writ/agent/daemon"
	"github.com/crn4/writ/agent/nodeplan"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var (
	ErrChain     = errors.New("member: the delegation is for another chain")
	ErrEnded     = errors.New("member: the delegation can never work again")
	ErrRetired   = errors.New("member: the pool is retired or removed")
	ErrRegenesis = errors.New("member: the chain went through a Regenesis")
)

type Source struct {
	l       *ledger.Ledger
	d       *delegation.Delegation
	now     func() time.Time
	book    *Book
	ttl     uint32
	table   uint64
	joined  uint64
	expired bool
	gen     uint64
	targets []Target
	built   uint64
	cached  bool
	regen   uint64
}

func NewSource(l *ledger.Ledger, d *delegation.Delegation, now func() time.Time, book *Book, ttl uint32) (*Source, error) {
	if l == nil || d == nil || now == nil || book == nil || ttl == 0 {
		return nil, daemon.ErrConfig
	}
	return &Source{l: l, d: d, now: now, book: book, ttl: ttl, regen: l.State().Control().Regenesis}, nil
}

func (s *Source) Height() uint64 { return s.l.Height() }

func (s *Source) Anchors() ([]fresh.Anchor, error) { return gate.Anchors(s.l.State()) }

func (s *Source) Expired() bool { return uint64(max(s.now().Unix(), 0)) >= s.d.NotAfter }

func (s *Source) Generation() uint64 {
	table, joined, expired := s.l.Chain().Table().Generation(), s.book.Generation(), s.Expired()
	if table != s.table || joined != s.joined || expired != s.expired {
		s.table, s.joined, s.expired = table, joined, expired
		s.gen++
	}
	return s.gen
}

func (s *Source) Ended() error {
	return ended(s.l.State(), s.l.Chain().Table().Time(), s.d, s.regen)
}

func ended(st *state.State, t uint64, d *delegation.Delegation, regen uint64) error {
	if !bytes.Equal(st.ChainID(), d.ChainID) || st.Control().Regenesis != regen {
		return ErrRegenesis
	}
	kid, ok := st.KeyByID(d.Pool.ID())
	if ok && st.Key(kid).Role == state.RolePool && !st.KeyUsable(kid, t) {
		return ErrRetired
	}
	return nil
}

func (s *Source) pool(st *state.State) (state.FID, error) {
	if !bytes.Equal(st.ChainID(), s.d.ChainID) {
		return 0, errors.Join(dataplane.ErrNotInForce, ErrChain)
	}
	kid, ok := st.KeyByID(s.d.Pool.ID())
	if !ok || st.Key(kid).Role != state.RolePool || s.Expired() {
		return 0, dataplane.ErrNotInForce
	}
	return state.FID(st.Key(kid).Owner), nil
}

func (s *Source) full() (*dataplane.Config, error) {
	st, tbl := s.l.State(), s.l.Chain().Table()
	pool, err := s.pool(st)
	if err != nil {
		return nil, err
	}
	return dataplane.BuildMember(st, tbl, pool, s.d.Member.Bytes, s.d.WireGuard)
}

func (s *Source) Plan() (nodeplan.Plan, error) {
	c, err := s.full()
	if err != nil {
		return nodeplan.Plan{}, err
	}
	c = s.book.Restrict(c)
	st, tbl := s.l.State(), s.l.Chain().Table()
	return nodeplan.Plan{Config: c, Policy: tbl, Names: dns.Build(st, c, s.ttl), Protocol: st.Control().AppVersion}, nil
}

func (s *Source) Targets() ([]Target, error) {
	built := s.l.Chain().Table().Generation()
	if s.cached && s.built == built && !s.Expired() {
		return s.targets, nil
	}
	s.cached = false
	c, err := s.full()
	if err != nil {
		return nil, err
	}
	st := s.l.State()
	out := make([]Target, 0, len(c.Peers))
	for i := range c.Peers {
		k := st.Key(st.Node(c.Peers[i].Node).Key)
		pk, err := sig.ParsePublicKey(k.Alg, k.Raw())
		if err != nil {
			continue
		}
		out = append(out, Target{ID: k.ID, Key: pk, WireGuard: c.Peers[i].WireGuard})
	}
	s.targets, s.built, s.cached = out, built, true
	return out, nil
}
