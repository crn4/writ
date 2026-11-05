package opgen

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"sync"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

type Mode uint8

const (
	Growth Mode = iota
	Churn
)

const (
	loadStep   = 10
	loadWindow = 3600
	loadOrphan = 2 * 3600
	groupNodes = 1000
	adoptBatch = 64
	eraBatch   = 2
	succEvery  = 5000
	bigLimit   = 1 << 30
)

var ErrLoadConfig = errors.New("opgen: invalid load configuration")

type LoadConfig struct {
	Seed     uint64
	Mode     Mode
	Nodes    int
	Ops      int
	BlockOps int
	P256     int
	Verify   bool
	Workers  int
}

type Block struct {
	Height uint64
	Time   uint64
	Txs    [][]byte
}

type Decile [10]int

type LoadStats struct {
	AdoptFacts, AdoptEras Decile
	Facts, FactsDead      [state.FactPool + 1]int
	Eras, ErasDead        int
	Ops, Blocks           int
	Kinds                 [op.KindPool + 1]int
	Ed25519, P256         int
	LiveNodes             int
	Nodes                 int
	Records, Dead         int
	Start, End            uint64
	State                 *state.State
}

type loadSubject struct {
	name    string
	key     *Key
	version int
	counter uint64
}

type loadEra struct {
	ref   op.EraRef
	subj  int
	group int
	admin bool
	nodes []int
	gone  bool
}

type loadNode struct {
	ref   op.FactRef
	key   string
	p256  bool
	group int
	era   int
	live  int
}

type loadFact struct {
	ref  op.FactRef
	node op.FactRef
}

type loadPool struct {
	ref   op.FactRef
	group int
}

type succession struct {
	group, old, new int
}

type pending struct {
	o       op.Op
	author  *Key
	signers []*Key
}

type loader struct {
	cfg      LoadConfig
	rng      *rand.Rand
	s        *state.State
	chain    *fold.Chain
	root     *Key
	rootCtr  uint64
	now      uint64
	height   uint64
	subjects []loadSubject
	eras     []loadEra
	admins   []int
	members  []int
	nodes    []loadNode
	live     []int
	facts    []loadFact
	pools    []loadPool
	orphans  []int
	fresh    []int
	deferred int
	orphEras []int
	later    []int
	laterN   []int
	succ     []succession
	ready    bool
	touched  map[op.FactRef]bool
	used     map[int]bool
	block    []pending
	keySeq   int
	names    int
	stats    LoadStats
	chainID  []byte
}

func (c *LoadConfig) normalize() error {
	if c.BlockOps == 0 {
		c.BlockOps = 100
	}
	if c.Workers == 0 {
		c.Workers = 4
	}
	if c.Nodes < 1 || c.Ops < 1 || c.BlockOps < 1 || c.Workers < 1 || c.Workers > 4 || c.P256 < 0 {
		return ErrLoadConfig
	}
	return nil
}

func Load(cfg LoadConfig, yield func(*Block) error) (*LoadStats, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	g := &loader{cfg: cfg, rng: rand.New(rand.NewPCG(cfg.Seed, 0x6f7067656e)), root: NewEd25519("load/root"),
		now: Start, touched: map[op.FactRef]bool{}, used: map[int]bool{}, chainID: []byte("writ-load")}
	p := params.Default()
	p.NotAfterWindow, p.OrphanWindow, p.Quarantine, p.DailyOps = loadWindow, loadOrphan, loadWindow, 1<<31
	s, err := state.New(&state.Genesis{ChainID: g.chainID, Params: p, RootKeys: []op.PubKey{g.root.Pub}, Threshold: 1,
		Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: NewEd25519("load/anchor").Pub}}})
	if err != nil {
		return nil, err
	}
	s.Commit()
	var v fold.Verifier = trusted{}
	if cfg.Verify {
		v = fold.Ed25519P256{}
	}
	g.s, g.chain = s, fold.NewReplica(s, v, Start)
	g.stats.Start = Start
	return g.run(yield)
}

type trusted struct{}

func (trusted) Verify(sig.Alg, []byte, []byte, *sig.Signature) bool { return true }

var growthMix = mix(map[op.Kind]int{op.KindGrant: 1, op.KindEnroll: 45, op.KindPool: 4, op.KindAssert: 30, op.KindRetract: 20})

const kindAdoptEra = op.KindPool + 1

var churnMix = mix(map[op.Kind]int{kindAdoptEra: 1, op.KindEnroll: 35, op.KindRetire: 10, op.KindAssert: 18, op.KindRetract: 18, op.KindGrant: 4,
	op.KindRevokeEra: 3, op.KindAdopt: 4, op.KindRotate: 3, op.KindPool: 2, op.KindExtend: 2})

func mix(m map[op.Kind]int) []op.Kind {
	var out []op.Kind
	for k := op.KindGrant; k <= kindAdoptEra; k++ {
		for range m[k] {
			out = append(out, k)
		}
	}
	return out
}

func (g *loader) run(yield func(*Block) error) (*LoadStats, error) {
	groups := max(1, (g.cfg.Nodes+groupNodes-1)/groupNodes)
	for i := range groups {
		g.grantAdmin(i)
	}
	schedule := growthMix
	if g.cfg.Mode == Churn {
		schedule = churnMix
	}
	plan := append([]op.Kind(nil), schedule...)
	cursor := 0
	for g.stats.Ops+len(g.block) < g.cfg.Ops {
		if len(g.block) >= g.cfg.BlockOps {
			if err := g.flush(yield); err != nil {
				return nil, err
			}
		}
		if len(g.block) == 0 && len(g.succ) > 0 && g.ready {
			g.succeed()
		}
		for len(g.block) == 0 && g.deferred > 0 {
			g.deferred--
			if !g.revoke() {
				g.deferred = 0
			}
		}
		if g.stats.Ops+len(g.block) >= g.cfg.Ops {
			break
		}
		if g.cfg.Mode == Churn && cursor > 0 && cursor%succEvery == 0 && len(g.block) > 0 && (g.stats.Ops+len(g.block))*10 < g.cfg.Ops*9 {
			g.startSuccession()
			g.ready = false
		}
		if cursor%len(plan) == 0 {
			g.rng.Shuffle(len(plan), func(i, j int) { plan[i], plan[j] = plan[j], plan[i] })
		}
		g.next(plan[cursor%len(plan)])
		cursor++
	}
	if err := g.flush(yield); err != nil {
		return nil, err
	}
	g.final()
	return &g.stats, nil
}

func (g *loader) next(k op.Kind) {
	ok := false
	switch k {
	case op.KindGrant:
		ok = g.grantMember()
	case op.KindEnroll:
		ok = g.enroll()
	case op.KindPool:
		ok = g.pool()
	case op.KindAssert:
		ok = g.assert()
	case op.KindRetract:
		ok = g.retract()
	case op.KindRetire:
		ok = g.retire()
	case op.KindRevokeEra:
		if len(g.block) > 0 {
			g.deferred++
			return
		}
		ok = g.revoke()
	case op.KindAdopt:
		ok = g.adopt()
	case kindAdoptEra:
		ok = g.adoptEras() || g.adopt()
	case op.KindRotate:
		ok = g.rotate()
	case op.KindExtend:
		ok = g.extend()
	}
	if !ok && !g.assert() && !g.enroll() {
		g.grantMember()
	}
}

func (g *loader) key(prefix string) (*Key, bool) {
	g.keySeq++
	name := fmt.Sprintf("load/%s/%d", prefix, g.keySeq)
	if g.cfg.P256 > 0 && g.keySeq%g.cfg.P256 == 0 {
		return NewP256(name), true
	}
	return NewEd25519(name), false
}

func (g *loader) base(author *Key, era int) op.Op {
	o := op.Op{ChainID: g.chainID, NotAfter: g.now + loadWindow}
	if author != nil {
		o.Author = author.ID
	}
	if era >= 0 {
		o.HasEra, o.Era = true, g.eras[era].ref
		g.used[era] = true
	}
	return o
}

func (g *loader) counter(subj int) uint64 {
	if subj < 0 {
		g.rootCtr++
		return g.rootCtr
	}
	g.subjects[subj].counter++
	return g.subjects[subj].counter
}

func (g *loader) emit(o op.Op, subj int, signers ...*Key) {
	var author *Key
	if subj >= 0 {
		author = g.subjects[subj].key
	}
	if !o.Kind.IsRevoke() {
		o.Counter = g.counter(subj)
	}
	g.block = append(g.block, pending{o: o, author: author, signers: signers})
}

func (g *loader) grantAdmin(group int) {
	k, _ := g.key("admin")
	g.subjects = append(g.subjects, loadSubject{name: fmt.Sprintf("admin%d", group), key: k})
	subj := len(g.subjects) - 1
	area := groupArea(group)
	o := g.base(nil, -1)
	o.Kind = op.KindGrant
	o.Body.Grant = op.Grant{Subject: k.Pub, Label: []byte(fmt.Sprintf("admin%d", group)), Caps: groupCaps(area, true),
		NodeLimit: bigLimit, DeviceLimit: bigLimit, FactLimit: bigLimit, Term: g.now + 400*params.Day, Guards: must(op.NewSubjects())}
	g.emit(o, -1, k)
	g.eras = append(g.eras, loadEra{ref: op.EraRef{Counter: g.rootCtr}, subj: subj, group: group, admin: true})
	g.admins = append(g.admins, len(g.eras)-1)
}

func groupArea(group int) string {
	return fmt.Sprintf("g%d", group)
}

func groupCaps(area string, admin bool) op.Caps {
	cs := []Cap{{"enroll", area}, {"own", area}, {"pool", area}, {"rule", area}}
	if admin {
		cs = append(cs, Cap{"grant", area}, Cap{"invite", area})
	}
	return Caps(cs)
}

func (g *loader) grantMember() bool {
	admin := g.admins[g.rng.IntN(len(g.admins))]
	a := &g.eras[admin]
	k, _ := g.key("member")
	g.subjects = append(g.subjects, loadSubject{name: fmt.Sprintf("m%d", len(g.subjects)), key: k})
	subj := len(g.subjects) - 1
	term := g.now + 400*params.Day
	if g.cfg.Mode == Churn {
		term = g.now + uint64(2+g.rng.IntN(5))*3600
	}
	o := g.base(g.subjects[a.subj].key, admin)
	o.Kind = op.KindGrant
	o.Body.Grant = op.Grant{Subject: k.Pub, Label: []byte(g.subjects[subj].name), Caps: groupCaps(groupArea(a.group), false),
		NodeLimit: bigLimit / 2, DeviceLimit: bigLimit / 2, FactLimit: bigLimit / 2, Term: term, Guards: must(op.NewSubjects())}
	g.emit(o, a.subj, k)
	g.eras = append(g.eras, loadEra{ref: op.EraRef{Author: g.subjects[a.subj].key.ID, Counter: g.subjects[a.subj].counter}, subj: subj,
		group: a.group, gone: true})
	g.fresh = append(g.fresh, len(g.eras)-1)
	return true
}

func (g *loader) actor(group int) int {
	if len(g.members) > 0 && g.rng.IntN(2) == 0 {
		for range 4 {
			i := g.rng.IntN(len(g.members))
			e := g.members[i]
			if g.eras[e].gone {
				continue
			}
			if !g.s.Alive(g.eid(e), g.now) {
				g.dropMember(i)
				continue
			}
			if group < 0 || g.eras[e].group == group {
				return e
			}
		}
	}
	if group < 0 {
		return g.admins[g.rng.IntN(len(g.admins))]
	}
	return g.admins[group]
}

func (g *loader) eid(e int) state.EID {
	id, _ := g.s.EraByRef(g.eras[e].ref)
	return id
}

func (g *loader) dropMember(i int) {
	e := g.members[i]
	g.members[i] = g.members[len(g.members)-1]
	g.members = g.members[:len(g.members)-1]
	g.eras[e].gone = true
	g.laterN = append(g.laterN, g.eras[e].nodes...)
	g.eras[e].nodes = nil
}

func (g *loader) enroll() bool {
	if len(g.live) >= g.cfg.Nodes && g.replace() {
		return true
	}
	e := g.actor(-1)
	era := &g.eras[e]
	k, p := g.key("node")
	o := g.base(g.subjects[era.subj].key, e)
	o.Kind = op.KindEnroll
	g.names++
	o.Body.Enroll = op.Enroll{Node: k.Pub, WireGuard: g.wireGuard(), Owner: op.Owner{Area: Path(groupArea(era.group))},
		Name: []byte(fmt.Sprintf("n%d", g.names)), Tags: noPaths}
	g.emit(o, era.subj, k)
	g.addNode(k, p, era.group, e, op.FactRef{Author: g.subjects[era.subj].key.ID, Counter: g.subjects[era.subj].counter})
	return true
}

func (g *loader) wireGuard() [op.WireGuardKeySize]byte {
	var w [op.WireGuardKeySize]byte
	for i := 0; i < len(w); i += 8 {
		v := g.rng.Uint64()
		for j := range 8 {
			w[i+j] = byte(v >> (8 * j))
		}
	}
	return w
}

func (g *loader) addNode(k *Key, p bool, group, era int, ref op.FactRef) {
	g.nodes = append(g.nodes, loadNode{ref: ref, key: k.Name, p256: p, group: group, era: era, live: len(g.live)})
	id := len(g.nodes) - 1
	g.live = append(g.live, id)
	g.touched[ref] = true
	g.eras[era].nodes = append(g.eras[era].nodes, id)
}

func (g *loader) unlive(id int) {
	n := &g.nodes[id]
	if n.live < 0 {
		return
	}
	last := g.live[len(g.live)-1]
	g.live[n.live] = last
	g.nodes[last].live = n.live
	g.live = g.live[:len(g.live)-1]
	n.live = -1
}

func (g *loader) pickNode() (int, bool) {
	for range 8 {
		if len(g.live) == 0 {
			return 0, false
		}
		id := g.live[g.rng.IntN(len(g.live))]
		n := &g.nodes[id]
		if g.touched[n.ref] {
			continue
		}
		f, ok := g.s.FactByRef(n.ref)
		if !ok || !g.s.HolderInForce(f, g.now) {
			if ok && g.s.FactOrphan(f, g.now) {
				g.orphans = append(g.orphans, id)
				continue
			}
			g.unlive(id)
			continue
		}
		return id, true
	}
	return 0, false
}

func (g *loader) nodeKey(n *loadNode) *Key {
	if n.p256 {
		return NewP256(n.key)
	}
	return NewEd25519(n.key)
}

func (g *loader) replace() bool {
	id, ok := g.pickNode()
	if !ok {
		return false
	}
	old := g.nodes[id]
	admin := g.admins[old.group]
	if e := old.era; !g.eras[e].admin && !g.eras[e].gone && g.s.Alive(g.eid(e), g.now) {
		admin = e
	}
	a := g.subjects[g.eras[admin].subj]
	k, p := g.key("node")
	o := g.base(a.key, admin)
	o.Kind = op.KindEnroll
	transfer := g.rng.IntN(2) == 0
	g.names++
	o.Body.Enroll = op.Enroll{Node: k.Pub, WireGuard: g.wireGuard(), Owner: op.Owner{Area: Path(groupArea(old.group))},
		Name: []byte(fmt.Sprintf("n%d", g.names)), Tags: noPaths, HasReplace: true, Replace: op.Replace{Node: old.ref, Transfer: transfer}}
	signers := []*Key{k}
	if transfer {
		signers = append(signers, g.nodeKey(&old))
	}
	g.emit(o, g.eras[admin].subj, signers...)
	g.touched[old.ref] = true
	g.unlive(id)
	g.addNode(k, p, old.group, admin, op.FactRef{Author: a.key.ID, Counter: g.subjects[g.eras[admin].subj].counter})
	return true
}

func (g *loader) retirePool() bool {
	for len(g.pools) > 0 {
		i := g.rng.IntN(len(g.pools))
		p := g.pools[i]
		if g.touched[p.ref] {
			return false
		}
		g.pools[i] = g.pools[len(g.pools)-1]
		g.pools = g.pools[:len(g.pools)-1]
		f, ok := g.s.FactByRef(p.ref)
		if !ok || g.s.Fact(f).GoneAt != 0 {
			continue
		}
		admin, found := g.adminOf(g.s.Fact(f).Basis)
		if !found {
			continue
		}
		o := g.base(g.subjects[g.eras[admin].subj].key, admin)
		o.Kind = op.KindRetire
		o.Body.Retire = op.Retire{Node: p.ref}
		g.emit(o, g.eras[admin].subj)
		g.touched[p.ref] = true
		return true
	}
	return false
}

func (g *loader) retire() bool {
	if g.rng.IntN(3) == 0 && g.retirePool() {
		return true
	}
	if len(g.live) < g.cfg.Nodes*9/10 {
		return g.enroll()
	}
	id, ok := g.pickNode()
	if !ok {
		return false
	}
	n := g.nodes[id]
	admin := g.admins[n.group]
	o := g.base(g.subjects[g.eras[admin].subj].key, admin)
	o.Kind = op.KindRetire
	o.Body.Retire = op.Retire{Node: n.ref}
	g.emit(o, g.eras[admin].subj)
	g.touched[n.ref] = true
	g.unlive(id)
	return true
}

func (g *loader) pool() bool {
	e := g.actor(-1)
	era := &g.eras[e]
	k, _ := g.key("pool")
	o := g.base(g.subjects[era.subj].key, e)
	o.Kind = op.KindPool
	o.Body.Pool = op.Pool{Key: k.Pub, Tags: noPaths, Owner: Path(groupArea(era.group)), MemberLimit: 1}
	g.emit(o, era.subj, k)
	ref := op.FactRef{Author: g.subjects[era.subj].key.ID, Counter: g.subjects[era.subj].counter}
	g.pools = append(g.pools, loadPool{ref: ref, group: era.group})
	g.touched[ref] = true
	return true
}

func (g *loader) assert() bool {
	id, ok := g.pickNode()
	if !ok {
		return false
	}
	n := g.nodes[id]
	e := g.actor(n.group)
	era := &g.eras[e]
	area := groupArea(n.group)
	o := g.base(g.subjects[era.subj].key, e)
	o.Kind = op.KindAssert
	var node op.FactRef
	if g.rng.IntN(2) == 0 {
		g.names++
		o.Body.Assert = op.Assert{Fact: op.Fact{Kind: op.FactTag, Node: n.ref, Tag: Path(area, fmt.Sprintf("t%d", g.names%64))}}
		node = n.ref
	} else {
		o.Body.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.PathTag, Path: Path(area)},
			Destination: op.Tag{Kind: op.PathTag, Path: Path(area)},
			Ports:       must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	}
	g.emit(o, era.subj)
	ref := op.FactRef{Author: g.subjects[era.subj].key.ID, Counter: g.subjects[era.subj].counter}
	g.facts = append(g.facts, loadFact{ref: ref, node: node})
	g.touched[ref] = true
	return true
}

func (g *loader) retract() bool {
	for range 8 {
		if len(g.facts) == 0 {
			return false
		}
		i := g.rng.IntN(len(g.facts))
		fct := g.facts[i]
		if g.touched[fct.ref] || fct.node != (op.FactRef{}) && g.touched[fct.node] {
			continue
		}
		g.facts[i] = g.facts[len(g.facts)-1]
		g.facts = g.facts[:len(g.facts)-1]
		f, ok := g.s.FactByRef(fct.ref)
		if !ok || !g.s.FactInForce(f, g.now) || g.s.Fact(f).GoneAt != 0 {
			continue
		}
		basis := g.s.Fact(f).Basis
		admin, found := g.adminOf(basis)
		if !found {
			continue
		}
		o := g.base(g.subjects[g.eras[admin].subj].key, admin)
		o.Kind = op.KindRetract
		o.Body.Retract = op.Retract{Facts: must(op.NewFactRefs(fct.ref))}
		g.emit(o, g.eras[admin].subj)
		g.touched[fct.ref] = true
		return true
	}
	return false
}

func (g *loader) adminOf(basis state.EID) (int, bool) {
	for _, a := range g.admins {
		id := g.eid(a)
		if basis == id || g.s.Era(basis).Issuer == id {
			return a, true
		}
	}
	return 0, false
}

func (g *loader) revoke() bool {
	for range 4 {
		if len(g.members) == 0 {
			return false
		}
		i := g.rng.IntN(len(g.members))
		e := g.members[i]
		if !g.s.Alive(g.eid(e), g.now) {
			g.dropMember(i)
			continue
		}
		if g.used[e] {
			continue
		}
		admin := g.admins[g.eras[e].group]
		o := g.base(g.subjects[g.eras[admin].subj].key, admin)
		o.Kind = op.KindRevokeEra
		o.Body.RevokeEra = op.RevokeEra{Era: g.eras[e].ref}
		g.emit(o, g.eras[admin].subj)
		for _, id := range g.eras[e].nodes {
			g.touched[g.nodes[id].ref] = true
		}
		g.dropMember(i)
		return true
	}
	return false
}

func (g *loader) adoptEras() bool {
	for len(g.orphEras) > 0 {
		group := g.eras[g.orphEras[len(g.orphEras)-1]].group
		var refs []op.EraRef
		var adopted []int
		for len(g.orphEras) > 0 && len(refs) < eraBatch {
			e := g.orphEras[len(g.orphEras)-1]
			if g.eras[e].group != group {
				break
			}
			g.orphEras = g.orphEras[:len(g.orphEras)-1]
			if g.used[e] || !g.s.EraOrphan(g.eid(e), g.now) {
				continue
			}
			g.used[e] = true
			for _, id := range g.eras[e].nodes {
				g.touched[g.nodes[id].ref] = true
			}
			refs = append(refs, g.eras[e].ref)
			adopted = append(adopted, e)
		}
		if len(refs) == 0 {
			continue
		}
		admin := g.admins[group]
		o := g.base(g.subjects[g.eras[admin].subj].key, admin)
		o.Kind = op.KindAdopt
		o.Body.Adopt = op.Adopt{Eras: must(op.NewEraRefs(refs...)), Facts: must(op.NewFactRefs())}
		g.emit(o, g.eras[admin].subj)
		g.fresh = append(g.fresh, adopted...)
		return true
	}
	return false
}

func (g *loader) adopt() bool {
	for len(g.orphans) > 0 {
		group := g.nodes[g.orphans[len(g.orphans)-1]].group
		var refs []op.FactRef
		for len(g.orphans) > 0 && len(refs) < adoptBatch {
			id := g.orphans[len(g.orphans)-1]
			n := &g.nodes[id]
			if n.group != group {
				break
			}
			g.orphans = g.orphans[:len(g.orphans)-1]
			if n.live < 0 {
				continue
			}
			if g.touched[n.ref] {
				g.laterN = append(g.laterN, id)
				continue
			}
			f, ok := g.s.FactByRef(n.ref)
			if !ok || !g.s.FactOrphan(f, g.now) {
				if !ok || !g.s.HolderInForce(f, g.now) {
					g.unlive(id)
				}
				continue
			}
			if g.rng.IntN(5) == 0 {
				g.unlive(id)
				continue
			}
			refs = append(refs, n.ref)
			n.era = g.admins[group]
			g.eras[n.era].nodes = append(g.eras[n.era].nodes, id)
			g.touched[n.ref] = true
		}
		if len(refs) == 0 {
			continue
		}
		admin := g.admins[group]
		o := g.base(g.subjects[g.eras[admin].subj].key, admin)
		o.Kind = op.KindAdopt
		o.Body.Adopt = op.Adopt{Eras: must(op.NewEraRefs()), Facts: must(op.NewFactRefs(refs...))}
		g.emit(o, g.eras[admin].subj)
		return true
	}
	return false
}

func (g *loader) startSuccession() {
	group := g.rng.IntN(len(g.admins))
	for _, sc := range g.succ {
		if sc.group == group {
			return
		}
	}
	old := g.admins[group]
	subj := g.eras[old].subj
	k := g.subjects[subj].key
	o := g.base(nil, -1)
	o.Kind = op.KindGrant
	o.Body.Grant = op.Grant{Subject: k.Pub, Caps: groupCaps(groupArea(group), true), NodeLimit: bigLimit, DeviceLimit: bigLimit,
		FactLimit: bigLimit, Term: g.now + 400*params.Day, Guards: must(op.NewSubjects())}
	g.emit(o, -1, k)
	g.eras = append(g.eras, loadEra{ref: op.EraRef{Counter: g.rootCtr}, subj: subj, group: group, admin: true})
	g.succ = append(g.succ, succession{group: group, old: old, new: len(g.eras) - 1})
}

func (g *loader) succeed() {
	for _, sc := range g.succ {
		o := g.base(nil, -1)
		o.Kind = op.KindRevokeEra
		o.Body.RevokeEra = op.RevokeEra{Era: g.eras[sc.old].ref}
		g.emit(o, -1)
		g.admins[sc.group] = sc.new
		for _, id := range g.eras[sc.old].nodes {
			g.touched[g.nodes[id].ref] = true
		}
		g.eras[sc.old].gone = true
		g.laterN = append(g.laterN, g.eras[sc.old].nodes...)
		g.eras[sc.old].nodes = nil
		for i := 0; i < len(g.members); {
			e := g.members[i]
			if g.eras[e].group != sc.group {
				i++
				continue
			}
			g.members[i] = g.members[len(g.members)-1]
			g.members = g.members[:len(g.members)-1]
			g.eras[e].gone = true
			g.later = append(g.later, e)
			for _, id := range g.eras[e].nodes {
				g.touched[g.nodes[id].ref] = true
			}
		}
		for i := 0; i < len(g.fresh); {
			if e := g.fresh[i]; g.eras[e].group == sc.group {
				g.fresh[i] = g.fresh[len(g.fresh)-1]
				g.fresh = g.fresh[:len(g.fresh)-1]
				g.later = append(g.later, e)
				continue
			}
			i++
		}
	}
	g.succ = g.succ[:0]
}

func (g *loader) rotate() bool {
	e := g.actor(-1)
	era := &g.eras[e]
	sub := &g.subjects[era.subj]
	sub.version++
	k, _ := g.key("rot")
	o := g.base(sub.key, e)
	o.Kind = op.KindRotate
	o.Body.Rotate = op.Rotate{New: k.Pub}
	g.emit(o, era.subj, k)
	sub.key, sub.counter = k, 0
	return true
}

func (g *loader) extend() bool {
	for range 4 {
		if len(g.members) == 0 {
			return false
		}
		e := g.members[g.rng.IntN(len(g.members))]
		id := g.eid(e)
		if g.used[e] || !g.s.Alive(id, g.now) {
			continue
		}
		admin := g.admins[g.eras[e].group]
		o := g.base(g.subjects[g.eras[admin].subj].key, admin)
		o.Kind = op.KindExtend
		o.Body.Extend = op.Extend{Era: g.eras[e].ref, Term: g.s.Era(id).Term + 4*3600}
		g.used[e] = true
		g.emit(o, g.eras[admin].subj)
		return true
	}
	return false
}

func (g *loader) flush(yield func(*Block) error) error {
	if len(g.block) == 0 {
		return nil
	}
	txs := g.sign()
	errs := make([]error, len(txs))
	if _, err := g.chain.Replay(txs, g.now, errs); err != nil {
		return err
	}
	for i, err := range errs {
		if err != nil {
			return fmt.Errorf("opgen: load op %d (kind %d) of block %d refused: %w", i, g.block[i].o.Kind, g.height+1, err)
		}
		g.stats.Kinds[g.block[i].o.Kind]++
		if o := &g.block[i].o; o.Kind == op.KindAdopt {
			d := (g.stats.Ops + i) * 10 / g.cfg.Ops
			if o.Body.Adopt.Eras.Len() > 0 {
				g.stats.AdoptEras[d]++
			} else {
				g.stats.AdoptFacts[d]++
			}
		}
	}
	g.height++
	g.stats.Ops += len(txs)
	g.stats.Blocks++
	if yield != nil {
		if err := yield(&Block{Height: g.height, Time: g.now, Txs: txs}); err != nil {
			return err
		}
	}
	g.block = g.block[:0]
	clear(g.touched)
	clear(g.used)
	for _, e := range g.fresh {
		g.eras[e].gone = false
		g.members = append(g.members, e)
	}
	g.fresh = g.fresh[:0]
	g.orphEras = append(g.orphEras, g.later...)
	g.orphans = append(g.orphans, g.laterN...)
	g.later, g.laterN = g.later[:0], g.laterN[:0]
	g.ready = true
	g.now += loadStep
	return nil
}

func (g *loader) sign() [][]byte {
	n := len(g.block)
	msgs := make([][]byte, n)
	sigs := make([][]*sig.Signature, n)
	roots := make([]*sig.Signature, n)
	for i := range g.block {
		msgs[i] = op.AppendSigned(nil, &g.block[i].o)
		sigs[i] = make([]*sig.Signature, 0, 1+len(g.block[i].signers))
		for _, k := range g.block[i].signers {
			if k.p256 != nil {
				g.stats.P256++
			} else {
				g.stats.Ed25519++
			}
		}
		if g.block[i].author == nil {
			g.stats.Ed25519++
		} else if g.block[i].author.p256 != nil {
			g.stats.P256++
		} else {
			g.stats.Ed25519++
		}
	}
	var wg sync.WaitGroup
	for w := range g.cfg.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < n; i += g.cfg.Workers {
				p := &g.block[i]
				if p.author == nil {
					v := g.root.Sign(msgs[i])
					roots[i] = &v
				} else {
					v := p.author.Sign(msgs[i])
					sigs[i] = append(sigs[i], &v)
				}
				for _, k := range p.signers {
					v := k.Sign(msgs[i])
					sigs[i] = append(sigs[i], &v)
				}
			}
		}()
	}
	wg.Wait()
	txs := make([][]byte, n)
	for i := range g.block {
		var root []op.RootSig
		if roots[i] != nil {
			root = []op.RootSig{{Index: 0, Sig: roots[i]}}
		}
		txs[i] = op.AppendEnvelope(nil, &g.block[i].o, root, sigs[i])
	}
	return txs
}

func (g *loader) final() {
	s, t := g.s, g.now
	g.stats.End, g.stats.State = t, s
	for e := range s.Eras() {
		g.stats.Records++
		g.stats.Eras++
		if !s.Alive(state.EID(e), t) {
			g.stats.Dead++
			g.stats.ErasDead++
		}
	}
	for f := range s.Facts() {
		fid := state.FID(f)
		g.stats.Records++
		if s.Fact(fid).Kind == state.FactNode {
			g.stats.Nodes++
			if s.HolderInForce(fid, t) {
				g.stats.LiveNodes++
			}
		}
		k := s.Fact(fid).Kind
		g.stats.Facts[k]++
		if !s.FactInForce(fid, t) {
			g.stats.Dead++
			g.stats.FactsDead[k]++
		}
	}
}
