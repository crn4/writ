package fold

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func (f *Fold) caps(e state.EID) op.Caps {
	c, _ := op.ParseCaps(f.s.EraCaps(e))
	return c
}

func (f *Fold) covers(e state.EID, act op.Action, paths ...op.Path) bool {
	c := f.capsOf(e)
	if !c.has[act] {
		return false
	}
	for _, p := range paths {
		if !c.covers(act, p) {
			return false
		}
	}
	return true
}

func (f *Fold) coversAll(e state.EID, act op.Action, area op.Path, tags op.Paths) bool {
	c := f.capsOf(e)
	if !c.has[act] || !c.covers(act, area) {
		return false
	}
	for t := tags.Cursor(); t.Next(); {
		if !c.covers(act, t.Path()) {
			return false
		}
	}
	return true
}

func (f *Fold) has(e state.EID, act op.Action) bool {
	return f.capsOf(e).has[act]
}

type need struct {
	nodes, devices, facts uint32
}

func (f *Fold) fits(e state.EID, t uint64, n need) bool {
	for x := e; x != state.NoEra; x = f.s.Era(x).Issuer {
		u, era := f.s.Usage(x, t), f.s.Era(x)
		if uint64(u.Nodes)+uint64(n.nodes) > uint64(era.NodeLimit) || u.Facts+n.facts > era.FactLimit {
			return false
		}
		if x == e && u.Devices+n.devices > era.DeviceLimit {
			return false
		}
	}
	return true
}

func (f *Fold) entitled(x *ctx, basis state.EID) bool {
	if f.root(x) {
		return true
	}
	return f.member(x) && (basis == x.era || f.s.Era(basis).Issuer == x.era)
}

func (f *Fold) fact(x *ctx, ref op.FactRef) (state.FID, error) {
	id, ok := f.s.FactByRef(ref)
	if !ok {
		return state.NoFact, ErrRef
	}
	return id, nil
}

func inNetworkRange(a [4]byte) bool {
	return a[0] == 100 && a[1]&0xc0 == 64
}

func (f *Fold) enroll(x *ctx, b *op.Enroll) error {
	s := f.s
	nodeID, wgID := b.Node.ID(), op.WireGuardID(&b.WireGuard)
	if _, taken := s.KeyByID(nodeID); taken {
		return ErrTaken
	}
	if _, taken := s.KeyByID(wgID); taken {
		return ErrTaken
	}
	if b.HasIPv4 && !inNetworkRange(b.IPv4) {
		return ErrState
	}
	spec := state.NodeSpec{Key: b.Node, KeyID: nodeID, WireGuard: b.WireGuard, WireGuardID: wgID, Name: b.Name, HasIPv4: b.HasIPv4, IPv4: b.IPv4}
	base := state.Fact{RefAuthor: x.author, RefCounter: x.e.Op.Counter}
	var tags op.Paths
	if b.ByInvite {
		if x.author == state.NoKey || s.Key(x.author).Role != state.RoleInvite {
			return ErrAuthor
		}
		inv := state.FID(s.Key(x.author).Owner)
		v := s.Invite(inv)
		if !s.FactLive(inv, x.t) || x.t >= v.Expiry || v.Remaining == 0 {
			return ErrState
		}
		spec.Area, tags = s.InviteOwner(inv), s.InviteTags(inv)
		if v.NodeLifetime != 0 {
			spec.LifetimeEnd = x.t + v.NodeLifetime
		}
		base.Basis, base.Author, base.ViaInvite = s.Fact(inv).Basis, s.Fact(inv).Author, true
		s.UseInvite(inv)
	} else {
		if !f.member(x) {
			return ErrRight
		}
		tags = b.Tags
		base.Basis, base.Author = x.era, x.subject
		if b.Owner.Personal {
			owner, ok := s.KeyByID(b.Owner.Subject)
			if !ok || owner != x.subject || !f.has(x.era, op.ActEnrollOwn) {
				return ErrRight
			}
			for t := tags.Cursor(); t.Next(); {
				if !f.covers(x.era, op.ActEnrollOwn, t.Path()) {
					return ErrRight
				}
			}
			spec.Personal, spec.Subject = true, owner
		} else {
			if !f.coversAll(x.era, op.ActEnroll, b.Owner.Area, tags) {
				return ErrRight
			}
			spec.Area = b.Owner.Area
		}
	}
	x.cosigner(b.Node.Alg, b.Node.Bytes)
	passed := state.NoFact
	if !b.ByInvite && b.HasReplace {
		old, err := f.replace(x, &b.Replace, &spec)
		if err != nil {
			return err
		}
		if b.Replace.Transfer {
			passed = old
		}
	}
	if h, taken := s.NameHolder(spec.Personal, spec.Subject, spec.Area, spec.Name, x.t); taken && h != passed {
		return ErrTaken
	}
	if spec.HasIPv4 {
		if h, taken := s.IPv4Holder(spec.IPv4, x.t); taken && h != passed {
			return ErrTaken
		}
	}
	n := need{nodes: 1, facts: 1 + uint32(tags.Len())}
	if spec.Personal {
		n.devices = 1
	}
	if !f.fits(base.Basis, x.t, n) {
		return ErrLimit
	}
	node := s.AddNode(base, &spec)
	i := uint32(1)
	for t := tags.Cursor(); t.Next(); i++ {
		tag := base
		tag.RefIndex = i
		s.AddTag(tag, node, t.Path())
	}
	s.RegisterFacts(x.author, x.e.Op.Counter, node, i)
	return nil
}

func (f *Fold) replace(x *ctx, r *op.Replace, spec *state.NodeSpec) (state.FID, error) {
	s := f.s
	old, err := f.fact(x, r.Node)
	if err != nil {
		return state.NoFact, err
	}
	if s.Fact(old).Kind != state.FactNode || x.t >= s.NodeRemoval(old) {
		return state.NoFact, ErrState
	}
	n := s.Node(old)
	if n.Personal != spec.Personal || (n.Personal && n.Subject != spec.Subject) ||
		(!n.Personal && !s.NodeArea(old).Equal(spec.Area)) {
		return state.NoFact, ErrRight
	}
	if !f.entitled(x, s.Fact(old).Basis) && !(n.Personal && n.Subject == x.subject) {
		return state.NoFact, ErrRight
	}
	if r.Transfer {
		k := s.Key(n.Key)
		x.cosigner(k.Alg, k.Raw())
	}
	s.Retire(old, x.t)
	return old, nil
}

func (f *Fold) invite(x *ctx, b *op.Invite) error {
	p := f.s.Params()
	if !f.member(x) || !f.coversAll(x.era, op.ActInvite, b.Owner, b.Tags) {
		return ErrRight
	}
	if !f.newKey(b.Key) {
		return ErrTaken
	}
	if b.Enrollments == 0 || b.Expiry <= x.t || b.Expiry-x.t > p.InviteMaxExpiry || b.NodeLifetime > p.NodeLifetimeMax {
		return ErrState
	}
	if !f.fits(x.era, x.t, need{facts: 1}) {
		return ErrLimit
	}
	id := f.s.AddInvite(state.Fact{RefAuthor: x.author, RefCounter: x.e.Op.Counter, Basis: x.era, Author: x.subject}, b, b.NodeLifetime)
	f.s.RegisterFacts(x.author, x.e.Op.Counter, id, 1)
	x.cosigner(b.Key.Alg, b.Key.Bytes)
	return nil
}

func (f *Fold) pool(x *ctx, b *op.Pool) error {
	s := f.s
	if !f.member(x) || !f.coversAll(x.era, op.ActPool, b.Owner, b.Tags) {
		return ErrRight
	}
	if !f.newKey(b.Key) {
		return ErrTaken
	}
	if !f.fits(x.era, x.t, need{nodes: b.MemberLimit, facts: 1 + uint32(b.Tags.Len())}) {
		return ErrLimit
	}
	base := state.Fact{RefAuthor: x.author, RefCounter: x.e.Op.Counter, Basis: x.era, Author: x.subject}
	pool := s.AddPool(base, b)
	i := uint32(1)
	for t := b.Tags.Cursor(); t.Next(); i++ {
		tag := base
		tag.RefIndex = i
		s.AddTag(tag, pool, t.Path())
	}
	s.RegisterFacts(x.author, x.e.Op.Counter, pool, i)
	x.cosigner(b.Key.Alg, b.Key.Bytes)
	return nil
}

func (f *Fold) assert(x *ctx, b *op.Fact) error {
	if !f.member(x) {
		return ErrRight
	}
	base := state.Fact{RefAuthor: x.author, RefCounter: x.e.Op.Counter, Basis: x.era, Author: x.subject}
	if err := f.factRight(x, b, true); err != nil {
		return err
	}
	if b.Kind == op.FactRoute && reservedRoute(b.Prefixes, f.s.Params().NetworkPrefix) {
		return ErrReserved
	}
	if !f.fits(x.era, x.t, need{facts: 1}) {
		return ErrLimit
	}
	var id state.FID
	switch b.Kind {
	case op.FactTag:
		node, _ := f.fact(x, b.Node)
		id = f.s.AddTag(base, node, b.Tag)
	case op.FactRoute:
		node, _ := f.fact(x, b.Node)
		id = f.s.AddRoute(base, node, b.Prefixes)
	default:
		src, dst := f.subjectOf(b.Source), f.subjectOf(b.Destination)
		id = f.s.AddAllow(base, b, src, dst)
	}
	f.s.RegisterFacts(x.author, x.e.Op.Counter, id, 1)
	return nil
}

func (f *Fold) subjectOf(t op.Tag) state.KID {
	if t.Kind != op.UserTag {
		return state.NoKey
	}
	k, ok := f.s.KeyByID(t.Subject)
	if !ok || f.s.Key(k).Role != state.RoleSubject || f.s.Subject(k) != k {
		return state.NoKey
	}
	return k
}

func (f *Fold) factRight(x *ctx, b *op.Fact, assert bool) error {
	s, e, subject := f.s, x.era, x.subject
	switch b.Kind {
	case op.FactTag, op.FactRoute:
		node, err := f.fact(x, b.Node)
		if err != nil {
			return err
		}
		if s.Fact(node).Kind == state.FactPool {
			return f.poolTagRight(x, node, b, assert)
		}
		if assert && !s.NodeInForce(node, x.t) {
			return ErrState
		}
		n := s.Node(node)
		if n.Personal {
			if n.Subject != subject {
				return ErrRight
			}
			if b.Kind == op.FactRoute && !f.has(e, op.ActRouteOwn) || b.Kind == op.FactTag && !f.covers(e, op.ActEnrollOwn, b.Tag) {
				return ErrRight
			}
			return nil
		}
		if b.Kind == op.FactTag && !f.covers(e, op.ActEnroll, s.NodeArea(node), b.Tag) {
			return ErrRight
		}
		if b.Kind == op.FactRoute && !f.covers(e, op.ActRoute, s.NodeArea(node)) {
			return ErrRight
		}
		return nil
	}
	if b.Source.Kind == op.UserTag && f.subjectOf(b.Source) == state.NoKey {
		return ErrRef
	}
	if b.Destination.Kind == op.UserTag {
		if f.subjectOf(b.Destination) != subject || !f.has(e, op.ActEnrollOwn) || b.Prefixes.Len() > 0 && !f.has(e, op.ActRouteOwn) {
			return ErrRight
		}
		return nil
	}
	if !f.covers(e, op.ActRule, b.Destination.Path) {
		return ErrRight
	}
	if b.Prefixes.Len() > 0 && !f.covers(e, op.ActRoute, b.Destination.Path) {
		return ErrRight
	}
	return nil
}

func (f *Fold) poolTagRight(x *ctx, pool state.FID, b *op.Fact, assert bool) error {
	if b.Kind != op.FactTag || assert && !f.s.HolderInForce(pool, x.t) {
		return ErrState
	}
	if !f.covers(x.era, op.ActPool, f.s.PoolArea(pool), b.Tag) {
		return ErrRight
	}
	return nil
}

func (f *Fold) retract(x *ctx, b *op.Retract) error {
	for c := b.Facts.Cursor(); c.Next(); {
		id, err := f.fact(x, c.FactRef())
		if err != nil {
			return err
		}
		fact := f.s.Fact(id)
		if f.s.IsHolder(id) || fact.GoneAt != 0 {
			return ErrState
		}
		if !f.entitled(x, fact.Basis) {
			return ErrRight
		}
		f.s.Retract(id, x.t)
	}
	return nil
}

func (f *Fold) retire(x *ctx, b *op.Retire) error {
	s := f.s
	id, err := f.fact(x, b.Node)
	if err != nil {
		return err
	}
	fact := s.Fact(id)
	if !s.IsHolder(id) || fact.GoneAt != 0 {
		return ErrState
	}
	switch {
	case x.author == s.HolderKey(id):
	case x.era == state.NoEra && !f.root(x):
		if !f.ownDevice(x, id) {
			return ErrRight
		}
	case !f.entitled(x, fact.Basis):
		return ErrRight
	}
	s.Retire(id, x.t)
	return nil
}

func (f *Fold) ownDevice(x *ctx, id state.FID) bool {
	if f.s.Fact(id).Kind != state.FactNode {
		return false
	}
	n := f.s.Node(id)
	return n.Personal && n.Subject == x.subject
}

func (f *Fold) adopt(x *ctx, b *op.Adopt) error {
	s := f.s
	if !f.root(x) && !f.member(x) {
		return ErrRight
	}
	for c := b.Eras.Cursor(); c.Next(); {
		e, ok := s.EraByRef(c.EraRef())
		if !ok {
			return ErrRef
		}
		era := s.Era(e)
		if !s.EraOrphan(e, x.t) || era.Subject == x.subject || s.Key(era.Subject).RevokedAt != 0 {
			return ErrState
		}
		if !f.root(x) {
			mine := s.Era(x.era)
			if mine.Issuer != state.NoEra || !f.has(x.era, op.ActGrant) || !f.caps(x.era).Contains(f.caps(e)) ||
				era.NodeLimit > mine.NodeLimit || era.DeviceLimit > mine.DeviceLimit || era.FactLimit > mine.FactLimit {
				return ErrRight
			}
			u := s.Usage(e, x.t)
			if !f.fits(x.era, x.t, need{nodes: u.Nodes, facts: u.Facts + 1}) {
				return ErrLimit
			}
		}
		s.AdoptEra(e, x.era, x.subject, x.t)
	}
	if b.Facts.Len() > 0 && f.root(x) {
		return ErrRight
	}
	for c := b.Facts.Cursor(); c.Next(); {
		id, err := f.fact(x, c.FactRef())
		if err != nil {
			return err
		}
		if !s.FactOrphan(id, x.t) {
			return ErrState
		}
		if err := f.adoptRight(x, id); err != nil {
			return err
		}
		n := need{facts: 1}
		switch s.Fact(id).Kind {
		case state.FactNode:
			n.nodes = 1
			if s.Node(id).Personal {
				n.devices = 1
			}
		case state.FactPool:
			n.nodes = s.Pool(id).MemberLimit
		}
		if !f.fits(x.era, x.t, n) {
			return ErrLimit
		}
		s.AdoptFact(id, x.era, x.subject)
	}
	return nil
}

func (f *Fold) adoptRight(x *ctx, id state.FID) error {
	s := f.s
	switch s.Fact(id).Kind {
	case state.FactNode:
		n := s.Node(id)
		if n.Personal {
			if n.Subject != x.subject || !f.has(x.era, op.ActEnrollOwn) {
				return ErrRight
			}
			return nil
		}
		if !f.covers(x.era, op.ActEnroll, s.NodeArea(id)) {
			return ErrRight
		}
		return nil
	case state.FactPool:
		if !f.covers(x.era, op.ActPool, s.PoolArea(id)) {
			return ErrRight
		}
		return nil
	case state.FactTag, state.FactRoute, state.FactAllow:
		b := s.FactAsOp(id)
		return f.factRight(x, &b, false)
	}
	return ErrState
}
