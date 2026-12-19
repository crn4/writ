package fold

import (
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

var (
	modelSubjects = []string{"A", "B", "U", "V"}
	modelAreas    = []string{"t1", "t2"}
	modelActs     = []struct {
		name string
		act  op.Action
	}{{"grant", op.ActGrant}, {"enroll", op.ActEnroll}, {"rule", op.ActRule}, {"route", op.ActRoute}, {"enrollOwn", op.ActEnrollOwn}, {"routeOwn", op.ActRouteOwn}, {"pool", op.ActPool}}
)

const (
	modelMaxT      = 8
	rejectsPerKind = 3
	maxChain       = 52
)

type modelCap struct {
	act  int
	area string
}

type modelEra struct {
	id      int
	subject string
	caps    []modelCap
}

type modelFact struct {
	id    int
	kind  string
	name  string
	tag   string
	owner string
}

type diff struct {
	n        *net
	rng      *rand.Rand
	t        int
	next     int
	eras     []modelEra
	facts    []modelFact
	steps    []string
	prefix   []string
	fails    []reject
	seq      int
	fuzz     bool
	gateways bool
	keys     int
	upgrades bool
}

type reject struct {
	kind string
	err  error
	run  string
}

func newDiff(t testing.TB, seed uint64) *diff {
	var rules uint64
	if v := os.Getenv("WRIT_DIFF_RULES"); v != "" {
		if _, err := fmt.Sscan(v, &rules); err != nil || rules > Rules {
			t.Fatalf("WRIT_DIFF_RULES=%s: rules 0 to %d", v, Rules)
		}
	}
	return &diff{n: newNetOn(t, rules, 1, nil), rng: rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))}
}

func (d *diff) pick(n int) int { return d.rng.IntN(n) }

func capsLiteral(cs []modelCap) string {
	parts := make([]string, len(cs))
	for i, c := range cs {
		if modelActs[c.act].act == op.ActRouteOwn {
			parts[i] = `cap("routeOwn", Set())`
			continue
		}
		parts[i] = fmt.Sprintf("cap(%q, Set(%q))", modelActs[c.act].name, c.area)
	}
	return "Set(" + strings.Join(parts, ", ") + ")"
}

func goCaps(cs []modelCap) op.Caps {
	items := make([]op.Cap, len(cs))
	for i, c := range cs {
		items[i] = op.Cap{Action: modelActs[c.act].act}
		if items[i].Action != op.ActRouteOwn {
			items[i].Area = must(op.NewArea(op.AreaItem{Path: path(c.area)}))
		}
	}
	return must(op.NewCaps(items...))
}

func adminModelCaps(area string) []modelCap {
	cs := make([]modelCap, len(modelActs))
	for i := range modelActs {
		cs[i] = modelCap{act: i, area: area}
		if modelActs[i].act == op.ActRouteOwn {
			cs[i].area = ""
		}
	}
	return cs
}

func eraArg(e *modelEra) string {
	if e == nil {
		return "NOERA"
	}
	return fmt.Sprint(e.id)
}

func eraName(e *modelEra) string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("e%d", e.id)
}

func (d *diff) record(call string, err error) {
	if err == nil {
		d.steps = append(d.steps, ".then("+call+")", d.snapshot())
		d.prefix = append(d.prefix, ".then("+call+")")
		return
	}
	kind := call[:strings.IndexByte(call, '(')]
	d.fails = append(d.fails, reject{kind: kind, err: err, run: "init\n    " + strings.Join(append(slices.Clone(d.prefix), ".then("+call+".fail())"), "\n    ")})
}

func (d *diff) modelEraOf(e state.EID) string {
	if e == state.NoEra {
		return "NOERA"
	}
	if m := d.modelEra(e); m != nil {
		return fmt.Sprint(m.id)
	}
	return "?"
}

func (d *diff) modelEra(e state.EID) *modelEra {
	for i := range d.eras {
		if d.goEra(&d.eras[i]) == e {
			return &d.eras[i]
		}
	}
	return nil
}

func (d *diff) nameOf(k state.KID) string {
	if k == state.NoKey {
		return "ROOT"
	}
	for _, s := range modelSubjects {
		if d.n.subjectKID(s) == k {
			return fmt.Sprintf("%q", s)
		}
	}
	return "?"
}

func set(items []string) string {
	return "Set(" + strings.Join(items, ", ") + ")"
}

func (d *diff) snapshot() string {
	s, t := d.n.s, d.n.now
	var gone, active, orphans, alive, eraOrphans, revoked, facts, eras, flows []string
	model := map[state.FID]int{}
	for _, f := range d.facts {
		fid, ok := s.FactByRef(d.n.facts[f.name])
		if !ok {
			continue
		}
		model[fid] = f.id
		id := fmt.Sprint(f.id)
		fact := s.Fact(fid)
		if fact.GoneAt != 0 {
			gone = append(gone, id)
		}
		if s.FactInForce(fid, t) {
			active = append(active, id)
		}
		if s.FactOrphan(fid, t) {
			orphans = append(orphans, id)
		}
		facts = append(facts, fmt.Sprintf("%s -> (%s, %s)", id, d.modelEraOf(fact.Basis), d.nameOf(fact.Author)))
	}
	for _, m := range d.eras {
		e := d.goEra(&m)
		id := fmt.Sprint(m.id)
		if s.Alive(e, t) {
			alive = append(alive, id)
		}
		if s.EraOrphan(e, t) {
			eraOrphans = append(eraOrphans, id)
		}
		era := s.Era(e)
		eras = append(eras, fmt.Sprintf("%s -> (%s, %s)", id, d.modelEraOf(era.Issuer), d.nameOf(era.Author)))
	}
	for _, name := range modelSubjects {
		if k := d.n.subjectKID(name); k != state.NoKey && s.Key(k).RevokedAt != 0 {
			revoked = append(revoked, fmt.Sprintf("%q", name))
		}
	}
	pairs := map[[2]int]bool{}
	for k := range tableFlows(access.NewBuilder().Build(s, t), s) {
		pairs[[2]int{model[k.src], model[k.dst]}] = true
	}
	for p := range pairs {
		flows = append(flows, fmt.Sprintf("(%d, %d)", p[0], p[1]))
	}
	slices.Sort(flows)
	return fmt.Sprintf(".expect(snap(%s, %s, %s, %s, %s, %s, Map(%s), Map(%s), %s))",
		set(gone), set(active), set(orphans), set(alive), set(eraOrphans), set(revoked), strings.Join(facts, ", "), strings.Join(eras, ", "), set(flows))
}

func (d *diff) actor() string {
	if d.pick(6) == 0 {
		return "root"
	}
	var live []string
	for _, s := range modelSubjects {
		for _, e := range d.erasOf(s) {
			if d.alive(e) {
				live = append(live, s)
				break
			}
		}
	}
	if len(live) > 0 && d.pick(5) > 0 {
		return live[d.pick(len(live))]
	}
	return modelSubjects[d.pick(len(modelSubjects))]
}

func (d *diff) goEra(e *modelEra) state.EID {
	id, _ := d.n.s.EraByRef(d.n.eras[eraName(e)])
	return id
}

func (d *diff) alive(e *modelEra) bool {
	return d.n.s.Alive(d.goEra(e), d.n.now)
}

func (d *diff) orphanEra() *modelEra {
	var c []*modelEra
	for i := range d.eras {
		if d.n.s.EraOrphan(d.goEra(&d.eras[i]), d.n.now) {
			c = append(c, &d.eras[i])
		}
	}
	if len(c) == 0 {
		return nil
	}
	return c[d.pick(len(c))]
}

func (d *diff) otherEra(s string, node *modelFact) *modelEra {
	basis := state.NoEra
	if fid, ok := d.n.s.FactByRef(d.n.facts[node.name]); ok {
		basis = d.n.s.Fact(fid).Basis
	}
	for _, e := range d.erasOf(s) {
		if d.goEra(e) != basis && d.alive(e) {
			return e
		}
	}
	return d.authorEra(s)
}

func (d *diff) personalNode() *modelFact {
	var c []*modelFact
	for i := range d.facts {
		if d.facts[i].owner != "" {
			c = append(c, &d.facts[i])
		}
	}
	if len(c) == 0 {
		return nil
	}
	return c[d.pick(len(c))]
}

func (d *diff) expiredEra() *modelEra {
	var c []*modelEra
	for i := range d.eras {
		e := &d.eras[i]
		if !d.alive(e) && d.n.s.Era(d.goEra(e)).ClosedAt == 0 {
			c = append(c, e)
		}
	}
	if len(c) == 0 {
		return nil
	}
	return c[d.pick(len(c))]
}

func (d *diff) orphanFact() *modelFact {
	var c []*modelFact
	for i := range d.facts {
		if fid, ok := d.n.s.FactByRef(d.n.facts[d.facts[i].name]); ok && d.n.s.FactOrphan(fid, d.n.now) {
			c = append(c, &d.facts[i])
		}
	}
	if len(c) == 0 {
		return nil
	}
	return c[d.pick(len(c))]
}

func (d *diff) seed(fixed ...int) {
	d.doGrant("root", nil, "B", adminModelCaps("t1"), 2, 6)
	d.doGrant("root", nil, "A", adminModelCaps("t1"), 2, 6)
	var member []modelCap
	for _, c := range []modelCap{{act: 1, area: "t1"}, {act: 2, area: "t1"}, {act: 4, area: "t1"}, {act: 5}, {act: 6, area: "t1"}} {
		if slices.Contains(fixed, c.act) || d.pick(2) == 0 {
			member = append(member, c)
		}
	}
	d.doGrant("A", &d.eras[1], "U", member, 2, 3+d.pick(4))
}

func (d *diff) orphanPrelude(variant int) {
	d.enrollAs("U", &d.eras[2], "", "t1", "t1")
	d.enrollAs("U", &d.eras[2], "U", "t1", "")
	if p := d.personalNode(); p != nil {
		d.routeAs("U", &d.eras[2], p)
	}
	if variant == 0 {
		if p := d.personalNode(); p != nil {
			d.doGrant("B", &d.eras[0], "U", []modelCap{{act: 4, area: "t1"}}, 1, 5)
			d.retireAs("U", &d.eras[len(d.eras)-1], p)
		}
	}
	if variant != 1 {
		d.enrollAs("B", &d.eras[0], "", "t1", "")
	}
	d.record("revokeEraP(ROOT, NOERA, 1)", d.n.revokeEra("root", "", "e1"))
	if p := d.personalNode(); p != nil && variant >= 2 {
		d.record(fmt.Sprintf(`adoptFactP("B", 0, %d)`, p.id), d.n.adopt("B", "e0", nil, []string{p.name}))
	}
	switch variant {
	case 1, 2:
		d.record(`adoptEraP("B", 0, 2)`, d.n.adopt("B", "e0", []string{"e2"}, nil))
	case 3:
		d.record(`revokeSubjP(ROOT, "U")`, d.n.revokeSubject("root", "U"))
	}
}

func (d *diff) flowPrelude() {
	d.doGrant("root", nil, "A", adminModelCaps("t1"), 2, 6+d.pick(3))
	d.doGrant("root", nil, "B", adminModelCaps("t2"), 2, 6+d.pick(3))
	if len(d.eras) != 2 {
		return
	}
	d.doGrant("A", &d.eras[0], "U", []modelCap{{act: 4, area: "t1"}, {act: 5}}, 1, 5)
	if len(d.eras) != 3 {
		return
	}
	d.enrollAs("A", &d.eras[0], "", "t1", "t1")
	gateway := len(d.facts)
	d.enrollAs("B", &d.eras[1], "", "t2", "t2")
	d.enrollAs("U", &d.eras[2], "U", "t1", "t1")
	t1, t2, u := op.Tag{Path: path("t1")}, op.Tag{Path: path("t2")}, op.Tag{Kind: op.UserTag, Subject: d.n.id("U")}
	none := must(op.NewPrefixes())
	d.allowAs("A", &d.eras[0], `"t1"`, t1, `"t1"`, t1, none)
	d.allowAs("B", &d.eras[1], `"t1"`, t1, `"t2"`, t2, none)
	d.allowAs("U", &d.eras[2], `"t1"`, t1, `"U"`, u, none)
	if len(d.facts) > gateway {
		d.routeAs("B", &d.eras[1], &d.facts[gateway])
	}
	if p := d.personalNode(); p != nil {
		d.routeAs("U", &d.eras[2], p)
	}
	d.allowAs("B", &d.eras[1], `"t1"`, t1, `"t2"`, t2, d.prefixes(allowedPrefixes))
	d.allowAs("U", &d.eras[2], `"t2"`, t2, `"U"`, u, d.prefixes(allowedPrefixes))
	d.allowAs("U", &d.eras[2], `"U"`, u, `"U"`, u, d.prefixes(allowedPrefixes))
}

func (d *diff) prelude(r int) {
	switch r % 4 {
	case 0:
		if r/4%4 != 0 {
			d.flowPrelude()
		}
	case 1:
		d.seed()
		d.enrollAs("U", &d.eras[2], "", "t1", "")
	case 2:
		d.seed(1, 4)
		d.orphanPrelude(r / 4 % 4)
	case 3:
		d.seed(1, 6)
		d.poolPrelude()
	}
}

func (d *diff) poolPrelude() {
	d.poolAs("U", &d.eras[2], "t1", "t1")
	d.enrollAs("U", &d.eras[2], "", "t1", "")
	if d.pick(2) == 0 {
		d.record("revokeEraP(ROOT, NOERA, 1)", d.n.revokeEra("root", "", "e1"))
	}
}

func (d *diff) erasOf(s string) []*modelEra {
	var out []*modelEra
	for i := range d.eras {
		if d.eras[i].subject == s {
			out = append(out, &d.eras[i])
		}
	}
	return out
}

func (d *diff) authorEra(s string) *modelEra {
	if s == "root" {
		return nil
	}
	if d.pick(10) == 0 {
		return d.anyEra()
	}
	es := d.erasOf(s)
	if len(es) == 0 || d.pick(10) == 0 {
		return nil
	}
	for _, e := range es {
		if d.alive(e) && d.pick(5) > 0 {
			return e
		}
	}
	return es[d.pick(len(es))]
}

func (d *diff) anyEra() *modelEra {
	if len(d.eras) == 0 {
		return nil
	}
	return &d.eras[d.pick(len(d.eras))]
}

func (d *diff) anyFact(kinds ...string) *modelFact {
	var c []*modelFact
	for i := range d.facts {
		if len(kinds) == 0 || slices.Contains(kinds, d.facts[i].kind) {
			c = append(c, &d.facts[i])
		}
	}
	if len(c) == 0 {
		return nil
	}
	return c[d.pick(len(c))]
}

func modelName(s string) string {
	if s == "root" {
		return "ROOT"
	}
	return fmt.Sprintf("%q", s)
}

var diffSteps = []struct {
	weight int
	run    func(*diff)
	narrow bool
}{
	{4, (*diff).grant, false},
	{2, (*diff).extend, false},
	{2, (*diff).revokeEra, true},
	{1, (*diff).revokeSubject, true},
	{4, (*diff).enroll, false},
	{2, (*diff).pool, false},
	{2, (*diff).assertTag, false},
	{2, (*diff).assertAllow, false},
	{3, (*diff).assertRoute, false},
	{2, (*diff).retract, true},
	{2, (*diff).retire, true},
	{3, (*diff).adopt, false},
	{6, (*diff).tick, true},
}

func (d *diff) step() bool {
	steps := diffSteps
	if d.fuzz {
		steps = fuzzOnlySteps
	}
	total := 0
	for _, s := range steps {
		total += s.weight
	}
	k := d.pick(total)
	for _, s := range steps {
		if k < s.weight {
			s.run(d)
			return s.narrow
		}
		k -= s.weight
	}
	return false
}

func (d *diff) term() int {
	return d.t + []int{3, 6}[d.pick(2)]
}

func (d *diff) grant() {
	s := d.actor()
	r := modelSubjects[d.pick(len(modelSubjects))]
	e := d.authorEra(s)
	lim := 1 + d.pick(2)
	term := d.term()
	var cs []modelCap
	if s == "root" {
		cs = adminModelCaps(modelAreas[d.pick(2)])
	} else if e != nil {
		for _, c := range e.caps {
			if d.pick(2) == 0 {
				cs = append(cs, c)
			}
		}
		if d.pick(6) == 0 {
			all := adminModelCaps(modelAreas[d.pick(2)])
			extra := all[d.pick(len(all))]
			if !slices.ContainsFunc(cs, func(c modelCap) bool { return c.act == extra.act }) {
				cs = append(cs, extra)
				slices.SortFunc(cs, func(a, b modelCap) int { return a.act - b.act })
			}
		}
	}
	d.doGrant(s, e, r, cs, lim, term)
}

func (d *diff) doGrant(s string, e *modelEra, r string, cs []modelCap, lim, term int) {
	q := fmt.Sprintf("grantP(%s, %s, %q, %s, %d, %d)", modelName(s), eraArg(e), r, capsLiteral(cs), lim, term)
	var label []byte
	if _, known := d.n.s.KeyByID(d.n.id(r)); !known {
		label = []byte(strings.ToLower(r))
	}
	devices, facts := uint32(1000), uint32(1000)
	if d.fuzz {
		devices, facts = uint32(d.pick(lim+1)), uint32(2+d.pick(6*lim))
	}
	err := d.n.send(call{author: s, era: eraName(e), kind: op.KindGrant, sign: []string{r}, body: func(b *op.Body) {
		b.Grant = op.Grant{Subject: d.n.pub(r), Label: label, Caps: goCaps(cs), NodeLimit: uint32(lim), DeviceLimit: devices, FactLimit: facts,
			Term: start + uint64(term)*day}
	}})
	if err == nil {
		a, cnt := d.n.lastRef(s)
		d.n.eras[fmt.Sprintf("e%d", d.next)] = op.EraRef{Author: a, Counter: cnt}
		d.eras = append(d.eras, modelEra{id: d.next, subject: r, caps: cs})
		d.next++
	}
	d.record(q, err)
}

func (d *diff) extend() {
	s := d.actor()
	e, x := d.authorEra(s), d.anyEra()
	if exp := d.expiredEra(); exp != nil && d.pick(2) == 0 {
		x, s, e = exp, "root", d.modelEra(d.n.s.Era(d.goEra(exp)).Issuer)
		if e != nil {
			s = e.subject
		}
	}
	if x == nil {
		return
	}
	term := d.term()
	q := fmt.Sprintf("extendP(%s, %s, %d, %d)", modelName(s), eraArg(e), x.id, term)
	err := d.n.send(call{author: s, era: eraName(e), kind: op.KindExtend, body: func(b *op.Body) {
		b.Extend = op.Extend{Era: d.n.eras[eraName(x)], Term: start + uint64(term)*day}
	}})
	d.record(q, err)
}

func (d *diff) revokeEra() {
	s := d.actor()
	x := d.anyEra()
	if x == nil {
		return
	}
	e := d.authorEra(s)
	if d.pick(5) < 2 {
		e = nil
	}
	q := fmt.Sprintf("revokeEraP(%s, %s, %d)", modelName(s), eraArg(e), x.id)
	d.record(q, d.n.revokeEra(s, eraName(e), eraName(x)))
}

func (d *diff) revokeSubject() {
	s := d.actor()
	r := modelSubjects[d.pick(len(modelSubjects))]
	if s != "root" && d.pick(2) == 0 {
		r = s
	}
	q := fmt.Sprintf("revokeSubjP(%s, %q)", modelName(s), r)
	d.record(q, d.n.revokeSubject(s, r))
}

func (d *diff) enroll() {
	s := d.actor()
	e := d.authorEra(s)
	if e == nil && s != "root" {
		return
	}
	own := ""
	area := modelAreas[d.pick(2)]
	if d.pick(3) == 0 {
		own = s
	}
	tag := ""
	if d.pick(3) > 0 {
		tag = modelAreas[d.pick(2)]
	}
	d.enrollAs(s, e, own, area, tag)
}

func (d *diff) enrollAs(s string, e *modelEra, own, area, tag string) {
	d.seq++
	name := fmt.Sprintf("n%d", d.seq)
	q := fmt.Sprintf("enrollP(%s, %s, %q, %q, %q)", modelName(s), eraArg(e), own, area, tag)
	var tags []string
	if tag != "" {
		tags = []string{tag}
	}
	goArea := area
	if own != "" {
		goArea = ""
	}
	err := d.n.enroll(s, eraName(e), name, goArea, tags...)
	if err == nil {
		d.facts = append(d.facts, modelFact{id: d.next, kind: "node", name: name, owner: own})
		if tag != "" {
			d.facts = append(d.facts, modelFact{id: d.next + 1, kind: "tag", name: name + "#" + tag})
		}
		d.next += 2
	}
	d.record(q, err)
}

func (d *diff) pool() {
	s := d.actor()
	e := d.authorEra(s)
	if e == nil && s != "root" {
		return
	}
	tag := ""
	if d.pick(3) > 0 {
		tag = modelAreas[d.pick(2)]
	}
	d.poolAs(s, e, modelAreas[d.pick(2)], tag)
}

func (d *diff) poolAs(s string, e *modelEra, area, tag string) {
	d.seq++
	key := fmt.Sprintf("pool%d", d.seq)
	q := fmt.Sprintf("enrollPoolP(%s, %s, %q, %q)", modelName(s), eraArg(e), area, tag)
	var tags []op.Path
	if tag != "" {
		tags = []op.Path{path(tag)}
	}
	limit := uint32(1)
	if d.fuzz {
		limit += uint32(d.pick(3))
	}
	err := d.n.send(call{author: s, era: eraName(e), kind: op.KindPool, sign: []string{key}, body: func(b *op.Body) {
		b.Pool = op.Pool{Key: d.n.pub(key), Tags: must(op.NewPaths(tags...)), Owner: path(area), MemberLimit: limit}
	}})
	if err == nil {
		a, cnt := d.n.lastRef(s)
		d.n.facts[key] = op.FactRef{Author: a, Counter: cnt}
		d.facts = append(d.facts, modelFact{id: d.next, kind: "pool", name: key})
		if tag != "" {
			d.n.facts[key+"#"+tag] = op.FactRef{Author: a, Counter: cnt, Index: 1}
			d.facts = append(d.facts, modelFact{id: d.next + 1, kind: "tag", name: key + "#" + tag})
		}
		d.next += 2
	}
	d.record(q, err)
}

func (d *diff) assertTag() {
	s := d.actor()
	e := d.authorEra(s)
	node := d.anyFact("node", "pool")
	if node == nil {
		return
	}
	tag := modelAreas[d.pick(2)]
	q := fmt.Sprintf("assertTagP(%s, %s, %d, %q)", modelName(s), eraArg(e), node.id, tag)
	err := d.n.assertTag(s, eraName(e), node.name, tag)
	if err == nil {
		d.seq++
		name := fmt.Sprintf("%s+%s#%d", node.name, tag, d.seq)
		d.n.facts[name] = d.n.facts[node.name+"+"+tag]
		d.facts = append(d.facts, modelFact{id: d.next, kind: "tag", name: name})
		d.next++
	}
	d.record(q, err)
}

func (d *diff) tagEnd() (string, op.Tag) {
	if d.pick(2) == 0 {
		a := modelAreas[d.pick(2)]
		return fmt.Sprintf("%q", a), op.Tag{Path: path(a)}
	}
	s := modelSubjects[d.pick(len(modelSubjects))]
	return fmt.Sprintf("%q", s), op.Tag{Kind: op.UserTag, Subject: d.n.id(s)}
}

var (
	routedPrefixes = []op.Prefix{{Addr: [16]byte{10}, Size: 4, Bits: 8}, {Addr: [16]byte{10, 1}, Size: 4, Bits: 16},
		{Addr: [16]byte{192, 168}, Size: 4, Bits: 16}, {Addr: [16]byte{0xfd, 0x10}, Size: 16, Bits: 16}}
	allowedPrefixes = []op.Prefix{{Addr: [16]byte{10}, Size: 4, Bits: 8}, {Addr: [16]byte{10, 1, 2}, Size: 4, Bits: 24},
		{Addr: [16]byte{172, 16}, Size: 4, Bits: 12}, {Addr: [16]byte{0xfd}, Size: 16, Bits: 8}}
)

var allowedPorts = []op.PortRange{{Proto: op.ProtoTCP, Low: 22, High: 22}, {Proto: op.ProtoTCP, Low: 8000, High: 8100},
	{Proto: op.ProtoUDP, Low: 53, High: 53}, {Proto: 1}}

func (d *diff) ports() op.PortRanges {
	if !d.gateways {
		return must(op.NewPortRanges(allowedPorts[0]))
	}
	a, b := allowedPorts[d.pick(len(allowedPorts))], allowedPorts[d.pick(len(allowedPorts))]
	if a == b {
		return must(op.NewPortRanges(a))
	}
	return must(op.NewPortRanges(a, b))
}

func (d *diff) prefixes(from []op.Prefix) op.Prefixes {
	if !d.gateways {
		return must(op.NewPrefixes(from[0]))
	}
	a, b := from[d.pick(len(from))], from[d.pick(len(from))]
	if a == b {
		return must(op.NewPrefixes(a))
	}
	return must(op.NewPrefixes(a, b))
}

func (d *diff) assertAllow() {
	s := d.actor()
	e := d.authorEra(s)
	src, srcTag := d.tagEnd()
	dst, dstTag := d.tagEnd()
	prefixes := must(op.NewPrefixes())
	if d.pick(3) == 0 {
		prefixes = d.prefixes(allowedPrefixes)
	}
	d.allowAs(s, e, src, srcTag, dst, dstTag, prefixes)
}

func (d *diff) allowAs(s string, e *modelEra, src string, srcTag op.Tag, dst string, dstTag op.Tag, prefixes op.Prefixes) {
	kind := "assertAllowP"
	if prefixes.Len() > 0 {
		kind = "assertGwAllowP"
	}
	q := fmt.Sprintf("%s(%s, %s, %s, %s)", kind, modelName(s), eraArg(e), src, dst)
	ports := d.ports()
	err := d.n.send(call{author: s, era: eraName(e), kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: srcTag, Destination: dstTag,
			Ports: ports, Prefixes: prefixes}}
	}})
	if err == nil {
		d.seq++
		name := fmt.Sprintf("allow%d", d.seq)
		a, cnt := d.n.lastRef(s)
		d.n.facts[name] = op.FactRef{Author: a, Counter: cnt}
		d.facts = append(d.facts, modelFact{id: d.next, kind: "allow", name: name})
		d.next++
	}
	d.record(q, err)
}

func (d *diff) assertRoute() {
	s := d.actor()
	node := d.anyFact("node")
	if d.pick(8) == 0 {
		node = d.anyFact("pool")
	}
	if node != nil && node.owner == "" && d.pick(2) == 0 {
		if p := d.personalNode(); p != nil {
			node, s = p, p.owner
		}
	}
	if node == nil {
		return
	}
	d.routeAs(s, d.authorEra(s), node)
}

var modelDNS = []string{"none", "inside", "outside", "reserved"}

func (d *diff) routeDNS(prefixes op.Prefixes) (string, op.Prefixes, op.Addresses) {
	kind := modelDNS[max(0, d.pick(len(modelDNS)+2)-2)]
	c := prefixes.Cursor()
	c.Next()
	first := c.Prefix()
	inside := op.Address{Addr: first.Addr, Size: first.Size}
	inside.Addr[first.Size-1] = 53
	if !inside.In(&first) {
		panic("routeDNS: a routed prefix too narrow for its inside address")
	}
	network := d.n.s.Params().NetworkPrefix
	reserved := []op.Address{{Addr: [16]byte{127, 0, 0, 53}, Size: 4}, {Addr: [16]byte{100, 64, 0, 53}, Size: 4},
		{Addr: [16]byte{169, 254, 169, 254}, Size: 4}, {Addr: [16]byte{0, 0, 0, 53}, Size: 4}, {Addr: [16]byte{224, 0, 0, 53}, Size: 4},
		{Addr: [16]byte{0: network[0], 1: network[1], 2: network[2], 3: network[3], 4: network[4], 5: network[5], 15: 53}, Size: 16},
		{Addr: [16]byte{0xfe, 0x80, 15: 53}, Size: 16}}
	switch kind {
	case "inside":
		return kind, prefixes, must(op.NewAddresses(inside))
	case "outside":
		return kind, prefixes, must(op.NewAddresses(inside, op.Address{Addr: [16]byte{172, 31, 0, 53}, Size: 4}))
	case "reserved":
		r := reserved[d.pick(len(reserved))]
		var items []op.Prefix
		for c := prefixes.Cursor(); c.Next(); {
			items = append(items, c.Prefix())
		}
		items = append(items, op.Prefix{Size: r.Size})
		return kind, must(op.NewPrefixes(items...)), must(op.NewAddresses(r))
	}
	return kind, prefixes, op.Addresses{}
}

func (d *diff) routeAs(s string, e *modelEra, node *modelFact) {
	kind, prefixes, dns := d.routeDNS(d.prefixes(routedPrefixes))
	q := fmt.Sprintf("assertRouteP(%s, %s, %d)", modelName(s), eraArg(e), node.id)
	if kind != "none" {
		q = fmt.Sprintf("assertRouteDnsP(%s, %s, %d, %q)", modelName(s), eraArg(e), node.id, kind)
	}
	err := d.n.send(call{author: s, era: eraName(e), kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: d.n.facts[node.name], Prefixes: prefixes, DNS: dns}}
	}})
	if err == nil {
		d.seq++
		name := fmt.Sprintf("route%d", d.seq)
		a, cnt := d.n.lastRef(s)
		d.n.facts[name] = op.FactRef{Author: a, Counter: cnt}
		d.facts = append(d.facts, modelFact{id: d.next, kind: "route", name: name})
		d.next++
	}
	d.record(q, err)
}

func (d *diff) retract() {
	s := d.actor()
	e := d.authorEra(s)
	f := d.anyFact("tag", "allow", "route")
	if f == nil {
		return
	}
	q := fmt.Sprintf("retractP(%s, %s, %d)", modelName(s), eraArg(e), f.id)
	err := d.n.send(call{author: s, era: eraName(e), kind: op.KindRetract, body: func(b *op.Body) {
		b.Retract = op.Retract{Facts: must(op.NewFactRefs(d.n.facts[f.name]))}
	}})
	d.record(q, err)
}

func (d *diff) retire() {
	s := d.actor()
	f := d.anyFact("node", "pool")
	e := d.authorEra(s)
	if p := d.personalNode(); p != nil && d.pick(2) == 0 {
		f, s, e = p, p.owner, d.otherEra(p.owner, p)
	}
	if f == nil {
		return
	}
	if d.pick(5) < 2 {
		e = nil
	}
	d.retireAs(s, e, f)
}

func (d *diff) retireAs(s string, e *modelEra, f *modelFact) {
	q := fmt.Sprintf("retireP(%s, %s, %d)", modelName(s), eraArg(e), f.id)
	err := d.n.send(call{author: s, era: eraName(e), kind: op.KindRetire, body: func(b *op.Body) {
		b.Retire = op.Retire{Node: d.n.facts[f.name]}
	}})
	d.record(q, err)
}

func (d *diff) admin() (string, *modelEra) {
	var c []*modelEra
	for i := range d.eras {
		e := &d.eras[i]
		if d.alive(e) && d.n.s.Era(d.goEra(e)).Issuer == state.NoEra {
			c = append(c, e)
		}
	}
	if len(c) == 0 {
		return "", nil
	}
	e := c[d.pick(len(c))]
	return e.subject, e
}

func (d *diff) adopt() {
	s := d.actor()
	e := d.authorEra(s)
	if a, ae := d.admin(); ae != nil && d.pick(10) < 7 {
		s, e = a, ae
	}
	if d.pick(2) == 0 {
		x := d.orphanEra()
		if x == nil || d.pick(5) == 0 {
			x = d.anyEra()
		}
		if x == nil {
			return
		}
		q := fmt.Sprintf("adoptEraP(%s, %s, %d)", modelName(s), eraArg(e), x.id)
		d.record(q, d.n.adopt(s, eraName(e), []string{eraName(x)}, nil))
		return
	}
	f := d.orphanFact()
	if f == nil || d.pick(5) == 0 {
		f = d.anyFact()
	}
	if f == nil {
		return
	}
	q := fmt.Sprintf("adoptFactP(%s, %s, %d)", modelName(s), eraArg(e), f.id)
	d.record(q, d.n.adopt(s, eraName(e), nil, []string{f.name}))
}

func (d *diff) tick() {
	if d.t >= modelMaxT || d.fuzz && d.pick(3) != 0 {
		return
	}
	d.t++
	d.n.tick(1)
	if d.fuzz {
		d.n.newBlock()
	}
	d.steps = append(d.steps, ".then(tick)", d.snapshot())
	d.prefix = append(d.prefix, ".then(tick)")
}

func (n *net) subjectKID(name string) state.KID {
	k, ok := n.s.KeyByID(n.id(name))
	if !ok {
		return state.NoKey
	}
	return k
}

const diffHeader = `module diff {
  import fold(MUTANTS = Set()).* from "./fold"

  def snap(wGone, wActive, wOrphan, wAlive, wEraOrphan, wRevoked, wFacts, wEras, wFlows) = and {
    allInv,
    facts.keys().filter(i => fact(i).gone) == wGone,
    facts.keys().filter(i => factActive(i)) == wActive,
    facts.keys().filter(i => factOrphan(i)) == wOrphan,
    eras.keys().filter(x => alive(x)) == wAlive,
    eras.keys().filter(x => eraOrphan(x)) == wEraOrphan,
    revoked == wRevoked,
    facts.keys().mapBy(i => (fact(i).basis, fact(i).author)) == wFacts,
    eras.keys().mapBy(x => (era(x).issuer, era(x).author)) == wEras,
    flows == wFlows,
  }

`

func TestWriteDifferential(t *testing.T) {
	out := os.Getenv("WRIT_DIFF_OUT")
	if out == "" {
		t.Skip("set WRIT_DIFF_OUT to generate the Quint differential test")
	}
	runs, steps := 60, 40
	all := os.Getenv("WRIT_DIFF_REJECTS") == "all"
	base := uint64(1)
	if v := os.Getenv("WRIT_DIFF_SEED"); v != "" {
		if _, err := fmt.Sscan(v, &base); err != nil {
			t.Fatal(err)
		}
	}
	var b strings.Builder
	b.WriteString(diffHeader)
	for r := range runs {
		d := newDiff(t, base+uint64(r))
		d.prelude(r)
		pinned := len(d.fails)
		for range steps {
			if len(d.steps) >= maxChain {
				break
			}
			d.step()
		}
		fmt.Fprintf(&b, "  run d%dTest = init\n    %s\n\n", r, strings.Join(d.steps, "\n    "))
		perKind := map[string]int{}
		for _, i := range d.rng.Perm(len(d.fails)) {
			f := d.fails[i]
			if i >= pinned {
				if !all && perKind[f.kind] >= rejectsPerKind {
					continue
				}
				perKind[f.kind]++
			}
			fmt.Fprintf(&b, "  // %v\n  run d%dReject%dTest = %s\n\n", f.err, r, i, f.run)
		}
	}
	b.WriteString("}\n")
	if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}
