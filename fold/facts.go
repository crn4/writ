package fold

import (
	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func (f *Fold) fact(x *ctx, ref op.FactRef) (state.FID, error) {
	id, ok := f.s.FactByRef(ref)
	if !ok {
		return state.NoFact, ErrRef
	}
	return id, nil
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
	if b.HasIPv4 && !authz.NetworkIPv4(b.IPv4) {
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
		if !authz.InviteOpen(s.FactLive(inv, x.t), v, x.t) {
			return ErrState
		}
		spec.Area, tags = s.InviteOwner(inv), s.InviteTags(inv)
		if v.NodeLifetime != 0 {
			spec.LifetimeEnd = x.t + v.NodeLifetime
		}
		base.Basis, base.Author, base.ViaInvite = s.Fact(inv).Basis, s.Fact(inv).Author, true
		s.UseInvite(inv)
	} else {
		if !x.actor().Member() {
			return ErrRight
		}
		tags = b.Tags
		base.Basis, base.Author = x.era, x.subject
		if b.Owner.Personal {
			owner, ok := s.KeyByID(b.Owner.Subject)
			if !ok || !f.rules.EnrollOwn(x.actor(), owner, tags) {
				return ErrRight
			}
			spec.Personal, spec.Subject = true, owner
		} else {
			if !f.rules.EnrollArea(x.actor(), b.Owner.Area, tags) {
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
	n := authz.Need{Nodes: 1, Facts: 1 + uint32(tags.Len())}
	if spec.Personal {
		n.Devices = 1
	}
	if !f.rules.Fits(base.Basis, x.t, n) {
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
	n, basis := s.Node(old), s.Fact(old).Basis
	if !authz.Replace(x.actor(), n, s.NodeArea(old), basis, s.Era(basis).Issuer, spec) {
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
	if !f.rules.Invite(x.actor(), b) {
		return ErrRight
	}
	if !f.newKey(b.Key) {
		return ErrTaken
	}
	if !f.rules.InviteTerms(b, x.t) {
		return ErrState
	}
	if !f.rules.Fits(x.era, x.t, authz.Need{Facts: 1}) {
		return ErrLimit
	}
	id := f.s.AddInvite(state.Fact{RefAuthor: x.author, RefCounter: x.e.Op.Counter, Basis: x.era, Author: x.subject}, b, b.NodeLifetime)
	f.s.RegisterFacts(x.author, x.e.Op.Counter, id, 1)
	x.cosigner(b.Key.Alg, b.Key.Bytes)
	return nil
}

func (f *Fold) pool(x *ctx, b *op.Pool) error {
	s := f.s
	if !f.rules.Pool(x.actor(), b) {
		return ErrRight
	}
	if !f.newKey(b.Key) {
		return ErrTaken
	}
	if !f.rules.Fits(x.era, x.t, authz.Need{Nodes: b.MemberLimit, Facts: 1 + uint32(b.Tags.Len())}) {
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
	if !x.actor().Member() {
		return ErrRight
	}
	base := state.Fact{RefAuthor: x.author, RefCounter: x.e.Op.Counter, Basis: x.era, Author: x.subject}
	node, v := f.rules.Target(b)
	if v != authz.OK {
		return denied[v]
	}
	if node != state.NoFact && !f.s.HolderInForce(node, x.t) {
		return ErrState
	}
	if v := f.rules.FactRight(x.actor(), b, node); v != authz.OK {
		return denied[v]
	}
	if b.Kind == op.FactRoute && authz.ReservedRoute(b.Prefixes, f.s.Params().NetworkPrefix) {
		return ErrReserved
	}
	if !f.rules.Fits(x.era, x.t, authz.Need{Facts: 1}) {
		return ErrLimit
	}
	var id state.FID
	switch b.Kind {
	case op.FactTag:
		id = f.s.AddTag(base, node, b.Tag)
	case op.FactRoute:
		id = f.s.AddRoute(base, node, b.Prefixes)
	default:
		src, dst := f.rules.SubjectOf(b.Source), f.rules.SubjectOf(b.Destination)
		id = f.s.AddAllow(base, b, src, dst)
	}
	f.s.RegisterFacts(x.author, x.e.Op.Counter, id, 1)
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
		if !authz.Entitled(x.actor(), fact.Basis, f.s.Era(fact.Basis).Issuer) {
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
	if !f.rules.Retire(x.actor(), id, fact.Basis, s.Era(fact.Basis).Issuer) {
		return ErrRight
	}
	s.Retire(id, x.t)
	return nil
}

func (f *Fold) adopt(x *ctx, b *op.Adopt) error {
	s := f.s
	a := x.actor()
	if !a.Root && !a.Member() {
		return ErrRight
	}
	for c := b.Eras.Cursor(); c.Next(); {
		e, ok := s.EraByRef(c.EraRef())
		if !ok {
			return ErrRef
		}
		era := s.Era(e)
		if !authz.Adoptable(a, era, s.EraOrphan(e, x.t), s.Key(era.Subject)) {
			return ErrState
		}
		if !a.Root {
			if !f.rules.AdoptEra(a, s.Era(x.era), era) {
				return ErrRight
			}
			u := s.Usage(e, x.t)
			if !f.rules.Fits(x.era, x.t, authz.Need{Nodes: u.Nodes, Facts: u.Facts + 1}) {
				return ErrLimit
			}
		}
		s.AdoptEra(e, x.era, x.subject, x.t)
	}
	if b.Facts.Len() > 0 && a.Root {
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
		if v := f.rules.AdoptFact(a, id); v != authz.OK {
			return denied[v]
		}
		if !f.rules.Fits(x.era, x.t, f.rules.AdoptNeed(id)) {
			return ErrLimit
		}
		s.AdoptFact(id, x.era, x.subject)
	}
	return nil
}
