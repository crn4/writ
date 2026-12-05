package snapshot

import (
	"bytes"
	"errors"
	"fmt"
	"math"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

var (
	ErrRecordOps = errors.New("snapshot: a checked record does not match its carried operations")
	ErrOpRight   = errors.New("snapshot: a carried operation's author had no right to it at its time")
	ErrOrphan    = errors.New("snapshot: an Adopt's former basis is not proven dead, or the Adopt is outside the window")
	ErrBinding   = errors.New("snapshot: a carried Revoke is not reflected in the fields it narrows")
	ErrNarrow    = errors.New("snapshot: a narrowing field is outside its bounds")
	ErrLimitNow  = errors.New("snapshot: an era in force is over its limits")
	ErrUniqueNow = errors.New("snapshot: a name, IPv4 or label has two holders now")
)

type RecordKind uint8

const (
	RecordEra RecordKind = iota + 1
	RecordFact
	RecordSubject
	RecordKey
)

type RecordError struct {
	Kind RecordKind
	ID   uint32
	Op   uint32
	Err  error
}

func (e *RecordError) Error() string {
	return fmt.Sprintf("snapshot: record %d of kind %d (operation %d): %v", e.ID, e.Kind, e.Op, e.Err)
}

func (e *RecordError) Unwrap() error {
	return e.Err
}

const never = math.MaxUint64

type rights struct {
	ix     *Index
	st     *state.State
	rules  authz.Rules
	cl     closure
	env    op.Envelope
	lim    op.Limits
	buf    []byte
	buf2   []byte
	t      uint64
	window uint64
	eras   int
	facts  int
}

func (v *Verifier) rights(st *state.State, t uint64) error {
	r := &v.rt
	r.ix, r.st, r.t = &v.ix, st, t
	r.rules.Reset(st)
	r.lim, r.window = st.Params().Limits, st.Params().OrphanWindow
	r.cl.reset(&v.ix, st)
	r.cl.checked(t)
	r.cl.run()
	r.eras, r.facts = 0, 0
	for i := range st.KeyCount() {
		k := state.KID(i)
		if st.Key(k).Role == state.RoleSubject && r.ix.Introduced(k) == NoOp {
			return &RecordError{Kind: RecordSubject, ID: uint32(k), Op: NoOp, Err: ErrRecordOps}
		}
	}
	for i := range st.EraCount() {
		e := state.EID(i)
		if r.cl.eras.has(uint32(e)) {
			r.eras++
			if err := r.era(e); err != nil {
				return err
			}
		}
	}
	for i := range st.FactCount() {
		f := state.FID(i)
		if r.cl.facts.has(uint32(f)) {
			r.facts++
			if err := r.fact(f); err != nil {
				return err
			}
		}
	}
	for pos := range uint32(r.ix.Len()) {
		if err := r.carried(pos); err != nil {
			return err
		}
	}
	if err := r.narrow(); err != nil {
		return err
	}
	return r.now()
}

func eraErr(e state.EID, p uint32, err error) error {
	return &RecordError{Kind: RecordEra, ID: uint32(e), Op: p, Err: err}
}

func factErr(f state.FID, p uint32, err error) error {
	return &RecordError{Kind: RecordFact, ID: uint32(f), Op: p, Err: err}
}

func (r *rights) decode(p uint32) (*op.Op, error) {
	if err := r.env.Decode(r.ix.Tx(p), &r.lim); err != nil {
		return nil, &OpError{Op: p, Height: r.ix.Op(p).Height, Err: fmt.Errorf("%w: %w", ErrOpDecode, err)}
	}
	return &r.env.Op, nil
}

func (r *rights) closedAt(e state.EID) uint64 {
	if c := r.st.Era(e).ClosedAt; c != 0 {
		return c
	}
	return never
}

func (r *rights) revokedAt(s state.KID) uint64 {
	if s == state.NoKey {
		return never
	}
	if v := r.st.Key(s).RevokedAt; v != 0 {
		return v
	}
	return never
}

func (r *rights) ownAt(e state.EID, tau uint64, p uint32) bool {
	if e == state.NoEra {
		return true
	}
	term, ok := r.ix.TermAt(e, p)
	return ok && tau < term && tau < r.closedAt(e)
}

func (r *rights) aliveAt(e state.EID, tau uint64, p uint32) bool {
	if e == state.NoEra {
		return true
	}
	issuer, _, _ := r.ix.IssuerAt(e, p)
	return r.ownAt(e, tau, p) && r.ownAt(issuer, tau, p)
}

func (r *rights) authorEra(c *Carried, p uint32) bool {
	if c.Flags&FlagRoot != 0 {
		return c.Era == state.NoEra
	}
	return c.Era != state.NoEra && r.st.Era(c.Era).Subject == c.Subject && r.aliveAt(c.Era, c.Time, p)
}

func (r *rights) actor(c *Carried) authz.Actor {
	return authz.Actor{Root: c.Flags&FlagRoot != 0, Author: c.Author, Subject: c.Subject, Era: c.Era}
}

func (r *rights) proofDeath(e state.EID, p uint32) uint64 {
	if e == state.NoEra {
		return never
	}
	g, ok := r.ix.Grant(e)
	if !ok || g >= p {
		return never
	}
	d, _ := r.ix.TermAt(e, p)
	for _, ev := range r.ix.EraEvents(e) {
		if ev.Op >= p {
			break
		}
		if ev.Kind == EvRevoke && ev.Op > g {
			d = min(d, r.ix.Op(ev.Op).Time)
		}
	}
	s, _ := r.ix.GrantSubject(e, p)
	for _, ev := range r.ix.SubjectEvents(s) {
		if ev.Op >= p {
			break
		}
		if ev.Kind == EvRevoke && ev.Op > g {
			d = min(d, r.ix.Op(ev.Op).Time)
		}
	}
	return d
}

func (r *rights) chainDeath(prev state.EID, p uint32) uint64 {
	issuer, _, _ := r.ix.IssuerAt(prev, p)
	return min(r.proofDeath(prev, p), r.proofDeath(issuer, p))
}

func (r *rights) orphanAt(prev state.EID, tau uint64, p uint32) error {
	if prev == state.NoEra {
		return ErrOrphan
	}
	d := r.chainDeath(prev, p)
	if d > tau || tau >= addSat(d, r.window) {
		return ErrOrphan
	}
	return nil
}

func (r *rights) era(e state.EID) error {
	era := r.st.Era(e)
	create := NoOp
	for _, ev := range r.ix.EraEvents(e) {
		if ev.Kind != EvCreate {
			continue
		}
		if state.KID(ev.Aux) != era.Subject {
			return eraErr(e, ev.Op, ErrRecordOps)
		}
		create = ev.Op
	}
	if create == NoOp {
		return eraErr(e, NoOp, ErrRecordOps)
	}
	o, err := r.decode(create)
	if err != nil {
		return err
	}
	g := &o.Body.Grant
	end := uint32(r.ix.Len())
	term, _ := r.ix.TermAt(e, end)
	issuer, author, _ := r.ix.IssuerAt(e, end)
	switch {
	case !bytes.Equal(r.st.EraCaps(e), g.Caps.Bytes()),
		era.NodeLimit != g.NodeLimit, era.DeviceLimit != g.DeviceLimit, era.FactLimit != g.FactLimit,
		era.Term != term,
		era.Issuer != issuer, era.Author != author:
		return eraErr(e, create, ErrRecordOps)
	}
	if err := r.eraAuth(e, create, g); err != nil {
		return eraErr(e, create, err)
	}
	for _, ev := range r.ix.EraEvents(e) {
		switch ev.Kind {
		case EvAdopt:
			if err := r.eraAuth(e, ev.Op, nil); err != nil {
				return eraErr(e, ev.Op, err)
			}
		case EvExtend:
			if err := r.extend(e, ev); err != nil {
				return eraErr(e, ev.Op, err)
			}
		}
	}
	return nil
}

func (r *rights) eraAuth(e state.EID, p uint32, g *op.Grant) error {
	c := r.ix.Op(p)
	era := r.st.Era(e)
	a := r.actor(c)
	tau := c.Time
	if a.Self(era.Subject) || tau >= r.revokedAt(era.Subject) || !r.authorEra(c, p) {
		return ErrOpRight
	}
	if !a.Root {
		mine := r.st.Era(c.Era)
		mine.Issuer, _, _ = r.ix.IssuerAt(c.Era, p)
		if g != nil && !r.rules.Issue(a, mine, g) || g == nil && !r.rules.AdoptEra(a, mine, era) {
			return ErrOpRight
		}
	}
	if g != nil {
		return nil
	}
	if !r.ownAt(e, tau, p) {
		return ErrOrphan
	}
	prev, _, _ := r.ix.IssuerAt(e, p)
	return r.orphanAt(prev, tau, p)
}

func (r *rights) extend(e state.EID, ev Event) error {
	c := r.ix.Op(ev.Op)
	issuer, _, _ := r.ix.IssuerAt(e, ev.Op)
	term, _ := r.ix.TermAt(e, ev.Op)
	if !authz.Extend(r.actor(c), issuer) || !r.authorEra(c, ev.Op) ||
		!authz.ExtendTerm(r.aliveAt(e, c.Time, ev.Op), term, ev.Value) {
		return ErrOpRight
	}
	return nil
}

func (r *rights) fact(f state.FID) error {
	fact := r.st.Fact(f)
	create := NoOp
	for _, ev := range r.ix.FactEvents(f) {
		if ev.Kind == EvCreate {
			create = ev.Op
		}
	}
	if create == NoOp {
		return factErr(f, NoOp, ErrRecordOps)
	}
	c := r.ix.Op(create)
	end := uint32(r.ix.Len())
	basis, author, _ := r.ix.BasisAt(f, end)
	if fact.Basis != basis || fact.Author != author || fact.RefIndex >= c.N {
		return factErr(f, create, ErrRecordOps)
	}
	o, err := r.decode(create)
	if err != nil {
		return err
	}
	if err := r.match(f, c, o); err != nil {
		return factErr(f, create, err)
	}
	if err := r.factAuth(f, create, o); err != nil {
		return factErr(f, create, err)
	}
	for _, ev := range r.ix.FactEvents(f) {
		if ev.Kind == EvAdopt {
			if err := r.adoptFact(f, ev.Op); err != nil {
				return factErr(f, ev.Op, err)
			}
		}
	}
	return nil
}

func (r *rights) keyOf(pub op.PubKey) state.KID {
	k, ok := r.st.KeyByID(pub.ID())
	if !ok {
		return state.NoKey
	}
	return k
}

func pathAt(ps op.Paths, i uint32) (op.Path, bool) {
	n := uint32(0)
	for c := ps.Cursor(); c.Next(); n++ {
		if p := c.Path(); n == i {
			return p, true
		}
	}
	return op.Path{}, false
}

func (r *rights) tagMatch(f state.FID, holder state.FID, tags op.Paths) bool {
	fact := r.st.Fact(f)
	if fact.Kind != state.FactTag || r.st.Attached(f).Node != holder {
		return false
	}
	want, ok := pathAt(tags, fact.RefIndex-1)
	return ok && want.Equal(r.st.FactAsOp(f).Tag)
}

func (r *rights) match(f state.FID, c *Carried, o *op.Op) error {
	st := r.st
	fact := st.Fact(f)
	holder := state.FID(c.First)
	switch o.Kind {
	case op.KindEnroll:
		b := &o.Body.Enroll
		if c.N != 1+uint32(b.Tags.Len()) {
			return ErrRecordOps
		}
		if fact.RefIndex > 0 {
			if !r.tagMatch(f, holder, b.Tags) {
				return ErrRecordOps
			}
			return nil
		}
		return r.nodeMatch(f, b)
	case op.KindPool:
		b := &o.Body.Pool
		if c.N != 1+uint32(b.Tags.Len()) {
			return ErrRecordOps
		}
		if fact.RefIndex > 0 {
			if !r.tagMatch(f, holder, b.Tags) {
				return ErrRecordOps
			}
			return nil
		}
		p := st.Pool(f)
		if fact.Kind != state.FactPool || p.Key != r.keyOf(b.Key) || !st.PoolArea(f).Equal(b.Owner) || p.MemberLimit != b.MemberLimit {
			return ErrRecordOps
		}
	case op.KindAssert:
		if c.N != 1 || fact.Kind == state.FactNode || fact.Kind == state.FactPool {
			return ErrRecordOps
		}
		r.buf = st.FactAsOp(f).Append(r.buf[:0])
		r.buf2 = o.Body.Assert.Fact.Append(r.buf2[:0])
		if !bytes.Equal(r.buf, r.buf2) {
			return ErrRecordOps
		}
	default:
		return ErrRecordOps
	}
	return nil
}

func (r *rights) nodeMatch(f state.FID, b *op.Enroll) error {
	st := r.st
	if st.Fact(f).Kind != state.FactNode {
		return ErrRecordOps
	}
	n := st.Node(f)
	wg, _ := st.KeyByID(op.WireGuardID(&b.WireGuard))
	personal, subject := b.Owner.Personal, state.NoKey
	if personal {
		k, ok := st.KeyByID(b.Owner.Subject)
		if !ok {
			return ErrRecordOps
		}
		subject = k
	}
	switch {
	case n.Key != r.keyOf(b.Node), n.WireGuard != wg, !bytes.Equal(st.Bytes(n.Name), b.Name),
		n.HasIPv4 != b.HasIPv4, n.IPv4 != b.IPv4, n.Personal != personal,
		personal && n.Subject != subject, !personal && !st.NodeArea(f).Equal(b.Owner.Area):
		return ErrRecordOps
	}
	return nil
}

func (r *rights) factAuth(f state.FID, p uint32, o *op.Op) error {
	c := r.ix.Op(p)
	st := r.st
	tau := c.Time
	if c.Flags&FlagRoot != 0 || !r.authorEra(c, p) {
		return ErrOpRight
	}
	a := r.actor(c)
	switch o.Kind {
	case op.KindEnroll:
		b := &o.Body.Enroll
		if b.HasIPv4 && !authz.NetworkIPv4(b.IPv4) {
			return ErrOpRight
		}
		if b.Owner.Personal {
			if !r.rules.EnrollOwn(a, st.Node(state.FID(c.First)).Subject, b.Tags) {
				return ErrOpRight
			}
		} else if !r.rules.EnrollArea(a, b.Owner.Area, b.Tags) {
			return ErrOpRight
		}
	case op.KindPool:
		if !r.rules.Pool(a, &o.Body.Pool) {
			return ErrOpRight
		}
	case op.KindAssert:
		b := &o.Body.Assert.Fact
		node, v := r.rules.Target(b)
		if v != authz.OK {
			return ErrOpRight
		}
		if node != state.NoFact {
			if gone := st.Fact(node).GoneAt; gone != 0 && gone <= tau {
				return ErrOpRight
			}
			if basis, _, ok := r.ix.BasisAt(node, p); !ok || !r.aliveAt(basis, tau, p) {
				return ErrOpRight
			}
		}
		if r.rules.FactRight(a, b, node) != authz.OK {
			return ErrOpRight
		}
		if b.Kind == op.FactRoute && (authz.ReservedRoute(b.Prefixes, st.Params().NetworkPrefix) || !authz.RouteDNS(b.Prefixes, b.DNS, st.Params().NetworkPrefix)) {
			return ErrOpRight
		}
	}
	return nil
}

func (r *rights) adoptFact(f state.FID, p uint32) error {
	c := r.ix.Op(p)
	if c.Flags&FlagRoot != 0 || !r.authorEra(c, p) {
		return ErrOpRight
	}
	if r.rules.AdoptFact(r.actor(c), f) != authz.OK {
		return ErrOpRight
	}
	prev, _, _ := r.ix.BasisAt(f, p)
	return r.orphanAt(prev, c.Time, p)
}

func (r *rights) carried(p uint32) error {
	c := r.ix.Op(p)
	switch c.Kind {
	case op.KindRevokeEra:
		return r.revokeEra(p, c)
	case op.KindRevokeSubject:
		return r.revokeSubject(p, c)
	}
	return nil
}

func (r *rights) revokeEra(p uint32, c *Carried) error {
	e := state.EID(c.Target)
	era := r.st.Era(e)
	era.Issuer, _, _ = r.ix.IssuerAt(e, p)
	era.Subject, _ = r.ix.GrantSubject(e, p)
	a := r.actor(c)
	if !authz.RevokeEra(a, era) || a.Era != state.NoEra && !r.authorEra(c, p) || a.Root && a.Era != state.NoEra {
		return &OpError{Op: p, Height: c.Height, Err: ErrOpRight}
	}
	if r.closedAt(e) > c.Time {
		return eraErr(e, p, ErrBinding)
	}
	return nil
}

func (r *rights) revokeSubject(p uint32, c *Carried) error {
	s := state.KID(c.Target)
	if !authz.RevokeSubject(r.actor(c), s) {
		return &OpError{Op: p, Height: c.Height, Err: ErrOpRight}
	}
	if r.revokedAt(s) > c.Time {
		return &RecordError{Kind: RecordSubject, ID: uint32(s), Op: p, Err: ErrBinding}
	}
	for _, ev := range r.ix.SubjectEvents(s) {
		if ev.Op >= p {
			break
		}
		if ev.Kind != EvCreate {
			continue
		}
		e := state.EID(ev.Ref)
		if term, _ := r.ix.TermAt(e, p); term > c.Time && r.closedAt(e) > c.Time {
			return eraErr(e, p, ErrBinding)
		}
	}
	return nil
}

func (r *rights) narrow() error {
	st := r.st
	for i := range st.EraCount() {
		e := state.EID(i)
		closed := st.Era(e).ClosedAt
		if closed == 0 {
			continue
		}
		g, ok := r.ix.Grant(e)
		if closed > r.t || ok && closed < r.ix.Op(g).Time {
			return eraErr(e, g, ErrNarrow)
		}
	}
	for i := range st.FactCount() {
		f := state.FID(i)
		gone := st.Fact(f).GoneAt
		if gone == 0 {
			continue
		}
		cr, ok := r.ix.Created(f)
		if gone > r.t || ok && gone < r.ix.Op(cr).Time {
			return factErr(f, cr, ErrNarrow)
		}
	}
	for i := range st.KeyCount() {
		k := state.KID(i)
		key := st.Key(k)
		if key.RevokedAt > r.t || key.Counter < r.ix.LastCounter(k) {
			return &RecordError{Kind: RecordKey, ID: uint32(k), Op: NoOp, Err: ErrNarrow}
		}
	}
	return nil
}

func (r *rights) now() error {
	st := r.st
	for i := range st.EraCount() {
		e := state.EID(i)
		if st.Alive(e, r.t) && !r.rules.Fits(e, r.t, authz.Need{}) {
			return eraErr(e, NoOp, ErrLimitNow)
		}
	}
	if err := st.CheckUnique(r.t); err != nil {
		return fmt.Errorf("%w: %w", ErrUniqueNow, err)
	}
	return nil
}
