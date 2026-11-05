package fold

import (
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const (
	fuzzSteps    = 80
	fuzzAnchors  = 7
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

var fuzzOnlySteps = append(slices.Clone(diffSteps), []struct {
	weight int
	run    func(*diff)
	narrow bool
}{
	{2, (*diff).anchorSet, false},
	{1, (*diff).rootKeys, false},
}...)

func (d *diff) freshName() string {
	d.keys++
	return fmt.Sprintf("control-%d", d.keys)
}

func (d *diff) cosigner(name string) string {
	if d.pick(10) == 0 {
		return d.stranger()
	}
	return name
}

func (d *diff) stranger() string {
	d.n.pub("stranger")
	return "stranger"
}

func (d *diff) anchorSet() {
	cur := d.n.s.Control().Anchors
	var remove []op.ValidatorKey
	for _, a := range cur {
		if d.pick(len(cur)) == 0 {
			remove = append(remove, a.Validator)
		}
	}
	if d.pick(8) == 0 {
		remove = append(remove, op.ValidatorKey{0xee, byte(d.keys)})
	}
	var add []op.Anchor
	var sign []string
	for range d.pick(3) {
		name := d.freshName()
		if d.pick(8) == 0 && len(cur) > 0 {
			k := d.n.s.Key(cur[d.pick(len(cur))].Freshness)
			add = append(add, op.Anchor{Validator: op.ValidatorKey{0xdd, byte(d.keys)}, Freshness: op.PubKey{Alg: k.Alg, Bytes: k.Raw()}})
			sign = append(sign, d.n.holder(k.Raw()))
			continue
		}
		v := op.ValidatorKey{0xcc, byte(d.keys), byte(d.keys >> 8)}
		switch {
		case d.pick(10) == 0 && len(cur) > 0:
			v = cur[d.pick(len(cur))].Validator
		case d.pick(6) == 0 && len(add) > 0:
			v = add[len(add)-1].Validator
		}
		add = append(add, op.Anchor{Validator: v, Freshness: d.n.pub(name)})
		sign = append(sign, d.cosigner(name))
	}
	vs, err1 := op.NewValidators(remove...)
	as, err2 := op.NewAnchors(add...)
	if err1 != nil || err2 != nil || vs.Len()+as.Len() == 0 {
		return
	}
	d.n.send(call{author: "root", kind: op.KindAnchorSet, sign: sign, body: func(b *op.Body) {
		b.AnchorSet = op.AnchorSet{Remove: vs, Add: as}
	}})
}

func (d *diff) rootKeys() {
	size := 1 + d.pick(3)
	var keys []op.PubKey
	var sign []string
	for range size {
		name := d.freshName()
		keys = append(keys, d.n.pub(name))
		sign = append(sign, d.cosigner(name))
	}
	if d.pick(10) == 0 {
		roots, _ := d.n.s.Root()
		k := d.n.s.Key(roots[0])
		keys = append(keys, op.PubKey{Alg: k.Alg, Bytes: k.Raw()})
		sign = append(sign, d.n.holder(k.Raw()))
	}
	pks, err := op.NewPubKeys(keys...)
	if err != nil {
		return
	}
	threshold := uint8(1 + d.pick(pks.Len()))
	d.n.send(call{author: "root", kind: op.KindRootKeys, sign: sign, body: func(b *op.Body) {
		b.RootKeys = op.RootKeys{Keys: pks, Threshold: threshold}
	}})
}

func invControl(s *state.State, start []state.Anchor) error {
	cur := s.Control().Anchors
	if len(cur) == 0 {
		return errors.New("control: no anchors")
	}
	roots, threshold := s.Root()
	if len(roots) == 0 || threshold == 0 || int(threshold) > len(roots) || 2*int(threshold) <= len(roots) {
		return fmt.Errorf("control: threshold %d of %d root keys", threshold, len(roots))
	}
	seen := map[op.KeyID]bool{}
	for _, k := range roots {
		id := op.PubKey{Alg: s.Key(k).Alg, Bytes: s.Key(k).Raw()}.ID()
		if seen[id] || s.Key(k).Dead {
			return errors.New("control: a root key repeats or is dead")
		}
		seen[id] = true
	}
	all := map[op.KeyID]bool{}
	for k := range s.Keys() {
		key := s.Key(state.KID(k))
		id := op.PubKey{Alg: key.Alg, Bytes: key.Raw()}.ID()
		if all[id] {
			return errors.New("control: one public key has two key records")
		}
		all[id] = true
	}
	validators := map[op.ValidatorKey]bool{}
	for _, a := range cur {
		id := op.PubKey{Alg: s.Key(a.Freshness).Alg, Bytes: s.Key(a.Freshness).Raw()}.ID()
		if validators[a.Validator] || seen[id] {
			return errors.New("control: a validator or freshness key repeats")
		}
		validators[a.Validator], seen[id] = true, true
	}
	moved := 0
	for _, pair := range [2][2][]state.Anchor{{start, cur}, {cur, start}} {
		in := map[op.ValidatorKey]bool{}
		for _, a := range pair[1] {
			in[a.Validator] = true
		}
		for _, a := range pair[0] {
			if !in[a.Validator] {
				moved++
			}
		}
	}
	if moved > 0 && 3*moved >= len(start) {
		return fmt.Errorf("control: %d anchors changed in a block of %d", moved, len(start))
	}
	return nil
}

func runSequence(t *testing.T, data []byte, check bool) [32]byte {
	if len(data) == 0 {
		return [32]byte{}
	}
	src := &fuzzSource{data: data[1:], rest: rand.NewPCG(uint64(data[0]), 0)}
	d := &diff{n: newNetAnchors(t, fuzzAnchors), rng: rand.New(src), gateways: true}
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
				d.n.mirror.anchors = d.n.f.anchors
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
	if err := r.CheckUnique(n.now); err != nil {
		t.Fatalf("snapshot and tail: unique names, addresses and labels: %v", err)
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
		if err := s.CheckUnique(now); err != nil {
			t.Fatalf("unique names, addresses and labels: %v", err)
		}
	}
	for _, err := range []error{
		agreesWithModel(s, now), invIrreversible(s, now, h), invRevokedNoEras(s, now), invRevokedSigners(s, now), invPersonal(s, now),
		invAuthority(s, now), invDepth(s), invLimits(s, now), invRetired(s), invInviteGone(s, now, h), invControl(s, n.start),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	tb := h.access.Build(s, now)
	flows, err := invFlows(s, now, tb)
	if err != nil {
		t.Fatal(err)
	}
	if derived {
		if err := invDataPlane(s, tb, flows); err != nil {
			t.Fatal(err)
		}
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

func holderInForce(s *state.State, f state.FID, t uint64) bool {
	switch fact := s.Fact(f); fact.Kind {
	case state.FactNode:
		return nodeInForce(s, f, t)
	case state.FactPool:
		return fact.GoneAt == 0 && alive(s, fact.Basis, t)
	}
	return false
}

func inForce(s *state.State, f state.FID, t uint64) bool {
	fact := s.Fact(f)
	switch fact.Kind {
	case state.FactNode:
		return nodeInForce(s, f, t)
	case state.FactTag, state.FactRoute:
		return fact.GoneAt == 0 && alive(s, fact.Basis, t) && holderInForce(s, s.Attached(f).Node, t)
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
			if s.Fact(s.Attached(f).Node).Kind != state.FactNode {
				continue
			}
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
	case state.FactPool:
		return !fact.ViaInvite && covers(c, op.ActPool, s.PoolArea(f))
	}
	b := s.FactAsOp(f)
	switch fact.Kind {
	case state.FactTag, state.FactRoute:
		node := s.Attached(f).Node
		if s.Fact(node).Kind == state.FactPool {
			return fact.Kind == state.FactTag && !fact.ViaInvite && covers(c, op.ActPool, s.PoolArea(node), b.Tag)
		}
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
			if s.Fact(f).Kind == state.FactPool {
				nodes += s.Pool(f).MemberLimit
			}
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
