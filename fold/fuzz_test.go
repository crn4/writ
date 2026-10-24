package fold

import (
	"fmt"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const (
	fuzzSteps    = 80
	derivedEvery = 4
)

type fuzzSource struct {
	data []byte
	rest *rand.PCG
}

func (s *fuzzSource) Uint64() uint64 {
	if len(s.data) == 0 {
		return s.rest.Uint64()
	}
	b := uint64(s.data[0])
	s.data = s.data[1:]
	return b<<56 | s.rest.Uint64()>>8&^0xff | b
}

type history struct {
	closed  []bool
	deadInv []bool
	flows   map[flowKey]bool
	access  *access.Builder
}

func FuzzSequence(f *testing.F) {
	for r := range 64 {
		seed := make([]byte, 1+6*fuzzSteps)
		seed[0] = byte(r)
		rng := rand.NewPCG(uint64(r), 1)
		for i := 1; i < len(seed); i++ {
			seed[i] = byte(rng.Uint64() >> 56)
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		first := runSequence(t, data, true)
		if second := runSequence(t, data, false); first != second {
			t.Fatal("the same sequence gave two AppHashes")
		}
	})
}

func runSequence(t *testing.T, data []byte, check bool) [32]byte {
	if len(data) == 0 {
		return [32]byte{}
	}
	src := &fuzzSource{data: data[1:], rest: rand.NewPCG(uint64(data[0]), 0)}
	d := &diff{n: newNet(t), rng: rand.New(src), gateways: true}
	d.n.strict = check
	d.prelude(int(data[0]))
	d.fuzz = true
	h := &history{access: access.NewBuilder()}
	cut := int(data[0]) * 7 % fuzzSteps
	for i := range fuzzSteps + 1 {
		narrow := i > 0 && d.step()
		if check {
			checkState(t, d.n, h, i%derivedEvery == 0 || i == fuzzSteps, narrow)
			if i == cut {
				d.n.mirror = New(restore(t, d.n.s, data[0]%4), d.n.f.verify)
			}
		}
	}
	if check {
		checkTail(t, d.n)
	}
	return d.n.s.Commit()
}

func checkTail(t *testing.T, n *net) {
	t.Helper()
	r := n.mirror.s
	if r.Commit() != n.s.Commit() {
		t.Fatal("snapshot and tail differ from the full history")
	}
	if err := r.CheckDerived(n.now); err != nil {
		t.Fatalf("snapshot and tail: derived state: %v", err)
	}
	if k, ok := sameFlows(tableFlowsAt(n.s, n.now), tableFlowsAt(r, n.now)); !ok {
		t.Fatalf("snapshot and tail: %v differs", k)
	}
}

func checkState(t *testing.T, n *net, h *history, derived, narrow bool) {
	t.Helper()
	s, now := n.s, n.now
	s.Commit()
	if err := s.CheckHash(); err != nil {
		t.Fatalf("incremental hash: %v", err)
	}
	if derived {
		if err := s.CheckDerived(now); err != nil {
			t.Fatalf("derived state: %v", err)
		}
	}
	for _, err := range []error{
		agreesWithModel(s, now), invIrreversible(s, now, h), invRevokedNoEras(s, now), invRevokedSigners(s, now), invPersonal(s, now),
		invAuthority(s, now), invDepth(s), invLimits(s, now), invRetired(s), invInviteGone(s, now, h),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	flows, err := invFlows(s, now, h.access.Build(s, now))
	if err != nil {
		t.Fatal(err)
	}
	if narrow {
		if err := invAntitone(h.flows, flows); err != nil {
			t.Fatal(err)
		}
	}
	h.flows = flows
}

func ownDeath(s *state.State, e state.EID) uint64 {
	if e == state.NoEra {
		return math.MaxUint64
	}
	era := s.Era(e)
	if era.ClosedAt != 0 {
		return min(era.ClosedAt, era.Term)
	}
	return era.Term
}

func ownAlive(s *state.State, e state.EID, t uint64) bool {
	return t < ownDeath(s, e)
}

func alive(s *state.State, e state.EID, t uint64) bool {
	return e == state.NoEra || ownAlive(s, e, t) && ownAlive(s, s.Era(e).Issuer, t)
}

func nodeInForce(s *state.State, f state.FID, t uint64) bool {
	fact := s.Fact(f)
	end := s.Node(f).LifetimeEnd
	return fact.GoneAt == 0 && alive(s, fact.Basis, t) && (end == 0 || t < end)
}

func inForce(s *state.State, f state.FID, t uint64) bool {
	fact := s.Fact(f)
	switch fact.Kind {
	case state.FactNode:
		return nodeInForce(s, f, t)
	case state.FactTag, state.FactRoute:
		return fact.GoneAt == 0 && alive(s, fact.Basis, t) && nodeInForce(s, s.Attached(f).Node, t)
	}
	return fact.GoneAt == 0 && alive(s, fact.Basis, t)
}

func agreesWithModel(s *state.State, t uint64) error {
	for e := range s.Eras() {
		id := state.EID(e)
		if s.Alive(id, t) != alive(s, id, t) || s.OwnAlive(id, t) != ownAlive(s, id, t) {
			return fmt.Errorf("era %d: state and model disagree on liveness", e)
		}
	}
	for i := range s.Facts() {
		if f := state.FID(i); s.FactInForce(f, t) != inForce(s, f, t) {
			return fmt.Errorf("fact %d: state and model disagree on being in force", i)
		}
	}
	return nil
}

func revoked(s *state.State, k state.KID) bool {
	return k != state.NoKey && s.Key(k).RevokedAt != 0
}

func invIrreversible(s *state.State, t uint64, h *history) error {
	for e := range s.Eras() {
		id := state.EID(e)
		if e == len(h.closed) {
			h.closed = append(h.closed, false)
		}
		if h.closed[e] && ownAlive(s, id, t) {
			return fmt.Errorf("era %d came back", e)
		}
		h.closed[e] = h.closed[e] || !ownAlive(s, id, t)
	}
	return nil
}

func invRevokedNoEras(s *state.State, t uint64) error {
	for e := range s.Eras() {
		if era := s.Era(state.EID(e)); revoked(s, era.Subject) && ownAlive(s, state.EID(e), t) {
			return fmt.Errorf("revoked subject %d holds live era %d", era.Subject, e)
		}
	}
	return nil
}

func eraSigners(s *state.State, e state.EID) []state.KID {
	if e == state.NoEra {
		return nil
	}
	era := s.Era(e)
	out := []state.KID{era.Subject, era.Author}
	if era.Issuer != state.NoEra {
		issuer := s.Era(era.Issuer)
		out = append(out, issuer.Subject, issuer.Author)
	}
	return out
}

func invRevokedSigners(s *state.State, t uint64) error {
	for i := range s.Facts() {
		f := state.FID(i)
		if !inForce(s, f, t) {
			continue
		}
		for _, k := range append(eraSigners(s, s.Fact(f).Basis), s.Fact(f).Author) {
			if revoked(s, k) {
				return fmt.Errorf("fact %d in force carries revoked subject %d", i, k)
			}
		}
	}
	return nil
}

func invPersonal(s *state.State, t uint64) error {
	for i := range s.Facts() {
		f := state.FID(i)
		fact := s.Fact(f)
		if !inForce(s, f, t) {
			continue
		}
		switch fact.Kind {
		case state.FactNode:
			if n := s.Node(f); n.Personal && (fact.Basis == state.NoEra || s.Era(fact.Basis).Subject != n.Subject) {
				return fmt.Errorf("personal device %d stands on another subject's era", i)
			}
		case state.FactTag, state.FactRoute:
			if n := s.Node(s.Attached(f).Node); n.Personal && fact.Author != n.Subject {
				return fmt.Errorf("fact %d on personal device by subject %d", i, fact.Author)
			}
		}
	}
	return nil
}

func eraCaps(s *state.State, e state.EID) op.Caps {
	c, err := op.ParseCaps(s.EraCaps(e))
	if err != nil {
		panic(err)
	}
	return c
}

func covers(c op.Caps, act op.Action, paths ...op.Path) bool {
	cp, ok := c.Find(act)
	if !ok {
		return false
	}
	for _, p := range paths {
		if !cp.Area.Covers(p) {
			return false
		}
	}
	return true
}

func has(c op.Caps, act op.Action) bool {
	_, ok := c.Find(act)
	return ok
}

func paths(ps op.Paths) []op.Path {
	var out []op.Path
	for c := ps.Cursor(); c.Next(); {
		out = append(out, c.Path())
	}
	return out
}

func authorized(s *state.State, f state.FID) bool {
	fact := s.Fact(f)
	if s.Era(fact.Basis).Subject != fact.Author {
		return false
	}
	c := eraCaps(s, fact.Basis)
	enroll := op.ActEnroll
	if fact.ViaInvite {
		enroll = op.ActInvite
	}
	switch fact.Kind {
	case state.FactNode:
		if n := s.Node(f); n.Personal {
			return n.Subject == fact.Author && has(c, op.ActEnrollOwn)
		}
		return covers(c, enroll, s.NodeArea(f))
	case state.FactInvite:
		return covers(c, op.ActInvite, append(paths(s.InviteTags(f)), s.InviteOwner(f))...)
	}
	b := s.FactAsOp(f)
	switch fact.Kind {
	case state.FactTag, state.FactRoute:
		node := s.Attached(f).Node
		if n := s.Node(node); n.Personal {
			if fact.Kind == state.FactRoute {
				return n.Subject == fact.Author && has(c, op.ActRouteOwn)
			}
			return n.Subject == fact.Author && covers(c, op.ActEnrollOwn, b.Tag)
		}
		if fact.Kind == state.FactRoute {
			return covers(c, op.ActRoute, s.NodeArea(node))
		}
		return covers(c, enroll, s.NodeArea(node), b.Tag)
	}
	routes := b.Prefixes.Len() > 0
	if b.Destination.Kind == op.UserTag {
		k, ok := s.KeyByID(b.Destination.Subject)
		return ok && s.Subject(k) == fact.Author && has(c, op.ActEnrollOwn) && (!routes || has(c, op.ActRouteOwn))
	}
	return covers(c, op.ActRule, b.Destination.Path) && (!routes || covers(c, op.ActRoute, b.Destination.Path))
}

func invAuthority(s *state.State, t uint64) error {
	for e := range s.Eras() {
		id := state.EID(e)
		era := s.Era(id)
		if !alive(s, id, t) || era.Issuer == state.NoEra {
			continue
		}
		issuer := s.Era(era.Issuer)
		if !eraCaps(s, era.Issuer).Contains(eraCaps(s, id)) || era.NodeLimit > issuer.NodeLimit ||
			era.DeviceLimit > issuer.DeviceLimit || era.FactLimit > issuer.FactLimit {
			return fmt.Errorf("live era %d is wider than its issuer %d", e, era.Issuer)
		}
	}
	for i := range s.Facts() {
		f := state.FID(i)
		if inForce(s, f, t) && s.Fact(f).Basis != state.NoEra && !authorized(s, f) {
			return fmt.Errorf("fact %d in force is not permitted by its basis era %d", i, s.Fact(f).Basis)
		}
	}
	return nil
}

func invDepth(s *state.State) error {
	for e := range s.Eras() {
		if issuer := s.Era(state.EID(e)).Issuer; issuer != state.NoEra && s.Era(issuer).Issuer != state.NoEra {
			return fmt.Errorf("era %d is deeper than root, admin, member", e)
		}
	}
	return nil
}

func under(s *state.State, basis, x state.EID) bool {
	return basis == x || basis != state.NoEra && s.Era(basis).Issuer == x
}

func invLimits(s *state.State, t uint64) error {
	for e := range s.Eras() {
		x := state.EID(e)
		if !alive(s, x, t) {
			continue
		}
		var nodes, devices, facts uint32
		for c := range s.Eras() {
			if child := state.EID(c); s.Era(child).Issuer == x && alive(s, child, t) {
				facts++
			}
		}
		for i := range s.Facts() {
			f := state.FID(i)
			basis := s.Fact(f).Basis
			if !inForce(s, f, t) || !under(s, basis, x) {
				continue
			}
			facts++
			if s.Fact(f).Kind != state.FactNode {
				continue
			}
			nodes++
			if basis == x && s.Node(f).Personal {
				devices++
			}
		}
		era := s.Era(x)
		if nodes > era.NodeLimit || devices > era.DeviceLimit || facts > era.FactLimit {
			return fmt.Errorf("era %d over its limits: %d nodes, %d devices, %d facts", e, nodes, devices, facts)
		}
	}
	return nil
}

func invRetired(s *state.State) error {
	for i := range s.Facts() {
		f := state.FID(i)
		if k := s.Fact(f).Kind; k != state.FactTag && k != state.FactRoute {
			continue
		}
		if s.Fact(s.Attached(f).Node).GoneAt != 0 && s.Fact(f).GoneAt == 0 {
			return fmt.Errorf("fact %d outlived its retired node", i)
		}
	}
	return nil
}

func invInviteGone(s *state.State, t uint64, h *history) error {
	for len(h.deadInv) < s.Facts() {
		h.deadInv = append(h.deadInv, false)
	}
	for i := range s.Facts() {
		f := state.FID(i)
		if s.Fact(f).Kind != state.FactInvite {
			continue
		}
		if h.deadInv[i] && inForce(s, f, t) {
			return fmt.Errorf("invite %d is in force again after its chain died", i)
		}
		h.deadInv[i] = h.deadInv[i] || !alive(s, s.Fact(f).Basis, t)
	}
	return nil
}
