package opgen

import (
	"errors"
	"strings"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const (
	Root      = "root"
	NoEra     = -1
	Start     = uint64(1_800_000_000)
	Unit      = uint64(3600)
	Orph      = 4
	factLimit = 100
)

var ErrUnsupported = errors.New("opgen: an operation kind the generator does not build")

var (
	areas     = map[string]bool{"t1": true, "t2": true}
	firstKey  = map[string]string{"A": "A1", "B": "B1", "U": "U1"}
	nextKey   = map[string]string{"A1": "A2", "B1": "B2", "U1": "U2", "r1": "r2"}
	thiefKeys = map[string]bool{"A1": true, "r1": true, "T1": true, "n3": true, "i3": true}
	chainIDs  = [][]byte{[]byte("writ-opgen"), []byte("writ-opgen-2"), []byte("writ-opgen-3")}
)

type Cap struct {
	Act  string
	Area string
}

func Admin(area string) []Cap {
	return []Cap{{"grant", area}, {"enroll", area}, {"invite", area}, {"pool", area}, {"rule", area}, {"own", area}}
}

func Without(cs []Cap, drop Cap) []Cap {
	var out []Cap
	for _, c := range cs {
		if c != drop {
			out = append(out, c)
		}
	}
	return out
}

type P struct {
	K    string
	Era  int
	X    int
	Subj string
	Caps []Cap
	Lim  uint32
	D    int
	Area string
	Dst  string
	NK   string
}

var P0 = P{Era: NoEra, X: -1, Lim: 1, D: 4, Area: "t1", Dst: "t1", NK: "n1"}

func PGrant(era int, subj string, caps []Cap, lim uint32, d int) P {
	p := P0
	p.K, p.Era, p.Subj, p.Caps, p.Lim, p.D = "grant", era, subj, caps, lim, d
	return p
}

func PEnroll(era int, owner, nk string) P {
	p := P0
	p.K, p.Era, p.Subj, p.NK = "enroll", era, owner, nk
	return p
}

func PAllow(era int, src, dst string) P {
	p := P0
	p.K, p.Era, p.Area, p.Dst = "allow", era, src, dst
	return p
}

func PX(k string, era, x int) P {
	p := P0
	p.K, p.Era, p.X = k, era, x
	return p
}

func PK(k string) P {
	p := P0
	p.K = k
	return p
}

type SOp struct {
	K    string
	By   string
	Era  int
	Key  string
	Co   string
	X    int
	Subj string
	Caps []Cap
	Lim  uint32
	Term int
	Area string
	Dst  string
	At   int
	Ch   int
}

type Signed struct {
	ID      int
	K       string
	By      string
	Key     string
	Co      string
	Time    int
	Height  uint64
	Tx      []byte
	Err     error
	Author  op.KeyID
	Counter uint64
}

func (s *Signed) Applied() bool {
	return s.Err == nil
}

type Net struct {
	Keys       *Keys
	S          *state.State
	Ops        []Signed
	T          int
	chain      *fold.Chain
	ch         int
	height     uint64
	last       uint64
	subj       map[string]string
	first      map[string]string
	root       string
	future     []Signed
	unresolved bool
}

func NewNet() *Net {
	return newNet(nil)
}

func newNet(future []Signed) *Net {
	ks := NewKeys()
	p := params.Default()
	p.NotAfterWindow, p.OrphanWindow, p.Quarantine = Unit, Orph*Unit, Unit
	s, err := state.New(&state.Genesis{ChainID: chainIDs[0], Params: p, RootKeys: []op.PubKey{ks.Get("r1").Pub}, Threshold: 1,
		Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: ks.Get("f1").Pub}}})
	if err != nil {
		panic(err)
	}
	s.Commit()
	return &Net{Keys: ks, S: s, chain: fold.NewReplica(s, fold.Ed25519P256{}, Start), ch: 1, last: Start,
		subj: map[string]string{}, first: map[string]string{}, root: "r1", future: future}
}

func GenesisChainID() []byte {
	return chainIDs[0]
}

func At(t int) uint64 {
	return Start + uint64(t)*Unit
}

func (n *Net) Applied() int {
	c := 0
	for i := range n.Ops {
		if n.Ops[i].Applied() {
			c++
		}
	}
	return c
}

func (n *Net) Tick() {
	n.T++
}

func (n *Net) SubjectKey(s string) string {
	return n.subj[s]
}

func (n *Net) RootKey() string {
	return n.root
}

func (n *Net) Chain() int {
	return n.ch
}

func (n *Net) Hon(by string, p P) Signed {
	key := n.subj[by]
	switch {
	case by == Root:
		key = n.root
	case p.K == "enrollInv":
		key = n.factKey(p.X)
	}
	co := ""
	switch p.K {
	case "grant":
		co = n.subj[p.Subj]
		if co == "" {
			co = firstKey[p.Subj]
		}
	case "rotate":
		co = nextKey[n.subj[by]]
	case "rootKeys":
		co = nextKey[n.root]
	case "enroll", "pool", "enrollInv":
		co = p.NK
	case "invite":
		co = "i1"
	}
	return n.sign(n.mop(by, p, key, co, n.ch), []string{key, co})
}

func (n *Net) Thief(by string, ch int, co string, p P) Signed {
	key := n.subj[by]
	switch {
	case by == Root:
		key = "r1"
	case p.K == "enrollInv":
		key = n.factKey(p.X)
	case by == "A":
		key = "A1"
	}
	signers := []string{key}
	if thiefKeys[co] {
		signers = append(signers, co)
	}
	return n.sign(n.mop(by, p, key, co, ch), signers)
}

func (n *Net) Seed(ops []SOp) {
	for _, o := range ops {
		n.T = o.At
		if o.Ch == 0 {
			o.Ch = 1
		}
		n.sign(o, []string{o.Key, o.Co})
	}
	n.T = n.Ops[len(n.Ops)-1].Time + 1
}

func (n *Net) mop(by string, p P, key, co string, ch int) SOp {
	return SOp{K: p.K, By: by, Era: p.Era, Key: key, Co: co, X: p.X, Subj: p.Subj, Caps: p.Caps, Lim: p.Lim, Term: n.T + p.D,
		Area: p.Area, Dst: p.Dst, At: n.T, Ch: ch}
}

func (n *Net) factKey(x int) string {
	if x >= 0 && x < len(n.Ops) && n.Ops[x].Applied() {
		return n.Ops[x].Co
	}
	return ""
}

func (n *Net) ref(x int) (op.KeyID, uint64) {
	if x >= 0 && x < len(n.Ops) {
		return n.Ops[x].Author, n.Ops[x].Counter
	}
	if x >= 0 && x < len(n.future) {
		return n.future[x].Author, n.future[x].Counter
	}
	n.unresolved = true
	return op.KeyID{0xff}, 1
}

func (n *Net) eraRef(x int) op.EraRef {
	a, c := n.ref(x)
	return op.EraRef{Author: a, Counter: c}
}

func (n *Net) factRef(x int) op.FactRef {
	a, c := n.ref(x)
	return op.FactRef{Author: a, Counter: c}
}

func (n *Net) identity(s string) op.KeyID {
	if k := n.first[s]; k != "" {
		return n.Keys.Get(k).ID
	}
	return n.Keys.Get(firstKey[s]).ID
}

func (n *Net) tag(x string) op.Tag {
	if areas[x] {
		return op.Tag{Kind: op.PathTag, Path: Path(x)}
	}
	return op.Tag{Kind: op.UserTag, Subject: n.identity(x)}
}

func (n *Net) aliveEra(by string, t uint64) (op.EraRef, bool) {
	k, ok := n.S.KeyByID(n.identity(by))
	if !ok {
		return op.EraRef{}, false
	}
	for e := range n.S.Eras() {
		era := n.S.Era(state.EID(e))
		if era.Subject == k && n.S.Alive(state.EID(e), t) {
			return EraRefOf(n.S, state.EID(e)), true
		}
	}
	return op.EraRef{}, false
}

func EraRefOf(s *state.State, e state.EID) op.EraRef {
	era := s.Era(e)
	r := op.EraRef{Counter: era.RefCounter}
	if era.RefAuthor != state.NoKey {
		r.Author = s.Key(era.RefAuthor).ID
	}
	return r
}

func (n *Net) counter(author op.KeyID, root bool) uint64 {
	if root {
		return n.S.Control().RootCounter + 1
	}
	if k, ok := n.S.KeyByID(author); ok {
		return n.S.LastCounter(k) + 1
	}
	return 1
}

func name(co string) []byte {
	return []byte(strings.ToLower(co))
}

func wireGuard(co string) [op.WireGuardKeySize]byte {
	k := NewEd25519("wg/" + co)
	return [op.WireGuardKeySize]byte(k.Pub.Bytes)
}

var noPaths = must(op.NewPaths())

func (n *Net) build(m SOp) (op.Op, error) {
	if m.Ch < 1 || m.Ch > len(chainIDs) {
		m.Ch = 1
	}
	o := op.Op{ChainID: chainIDs[m.Ch-1], NotAfter: At(m.At + 1)}
	root := m.By == Root
	if !root {
		o.Author = n.Keys.Get(m.Key).ID
	}
	if m.Era != NoEra {
		o.HasEra, o.Era = true, n.eraRef(m.Era)
	}
	b := &o.Body
	switch m.K {
	case "grant":
		o.Kind = op.KindGrant
		sub := n.Keys.Get(m.Co).Pub
		var label []byte
		if _, known := n.S.KeyByID(sub.ID()); !known {
			label = []byte(strings.ToLower(m.Subj))
		}
		b.Grant = op.Grant{Subject: sub, Label: label, Caps: Caps(m.Caps), NodeLimit: m.Lim, DeviceLimit: m.Lim, FactLimit: factLimit,
			Term: At(m.Term), Guards: must(op.NewSubjects())}
	case "extend":
		o.Kind = op.KindExtend
		b.Extend = op.Extend{Era: n.eraRef(m.X), Term: At(m.Term)}
	case "revokeEra":
		o.Kind = op.KindRevokeEra
		b.RevokeEra = op.RevokeEra{Era: n.eraRef(m.X)}
	case "revokeSubj":
		o.Kind = op.KindRevokeSubject
		b.RevokeSubject = op.RevokeSubject{Subject: n.identity(m.Subj)}
	case "rotate":
		o.Kind = op.KindRotate
		b.Rotate = op.Rotate{New: n.Keys.Get(m.Co).Pub}
		if !o.HasEra {
			o.Era, o.HasEra = n.aliveEra(m.By, At(m.At))
		}
	case "enroll", "enrollInv":
		o.Kind = op.KindEnroll
		b.Enroll = op.Enroll{Node: n.Keys.Get(m.Co).Pub, WireGuard: wireGuard(m.Co), Name: name(m.Co), Tags: noPaths}
		switch {
		case m.K == "enrollInv":
			b.Enroll.ByInvite = true
		case m.Subj != "":
			b.Enroll.Owner = op.Owner{Personal: true, Subject: n.identity(m.Subj)}
		default:
			b.Enroll.Owner = op.Owner{Area: Path(m.Area)}
		}
	case "pool":
		o.Kind = op.KindPool
		b.Pool = op.Pool{Key: n.Keys.Get(m.Co).Pub, Tags: noPaths, Owner: Path(m.Area), MemberLimit: 1}
	case "invite":
		o.Kind = op.KindInvite
		b.Invite = op.Invite{Key: n.Keys.Get(m.Co).Pub, Tags: noPaths, Owner: Path(m.Area), Enrollments: 1, Expiry: At(m.Term)}
	case "allow":
		o.Kind = op.KindAssert
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: n.tag(m.Area), Destination: n.tag(m.Dst),
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	case "retract":
		o.Kind = op.KindRetract
		b.Retract = op.Retract{Facts: must(op.NewFactRefs(n.factRef(m.X)))}
	case "retire":
		o.Kind = op.KindRetire
		b.Retire = op.Retire{Node: n.factRef(m.X)}
	case "adoptEra":
		o.Kind = op.KindAdopt
		b.Adopt = op.Adopt{Eras: must(op.NewEraRefs(n.eraRef(m.X))), Facts: must(op.NewFactRefs())}
	case "adoptFact":
		o.Kind = op.KindAdopt
		b.Adopt = op.Adopt{Eras: must(op.NewEraRefs()), Facts: must(op.NewFactRefs(n.factRef(m.X)))}
	case "rootKeys":
		o.Kind = op.KindRootKeys
		b.RootKeys = op.RootKeys{Keys: must(op.NewPubKeys(n.Keys.Get(m.Co).Pub)), Threshold: 1}
	default:
		return o, ErrUnsupported
	}
	if !o.Kind.IsRevoke() {
		o.Counter = n.counter(o.Author, root)
	}
	return o, nil
}

func (n *Net) sign(m SOp, signers []string) Signed {
	s := Signed{ID: len(n.Ops), K: m.K, By: m.By, Key: m.Key, Co: m.Co, Time: m.At}
	t := At(m.At)
	if t < n.last {
		panic("opgen: an operation before the last block")
	}
	if m.K == "regen" {
		s.Tx, s.Err = n.regenerate(m, t)
	} else {
		o, err := n.build(m)
		if err != nil {
			panic(err)
		}
		s.Author, s.Counter = o.Author, o.Counter
		s.Tx = n.envelope(&o, m, signers)
		errs := []error{nil}
		if _, err := n.chain.Replay([][]byte{s.Tx}, t, errs); err != nil {
			panic(err)
		}
		s.Err = errs[0]
	}
	n.height++
	s.Height, n.last = n.height, t
	if s.Err == nil {
		n.track(m)
	}
	n.Ops = append(n.Ops, s)
	n.T = m.At + 1
	return s
}

func (n *Net) envelope(o *op.Op, m SOp, signers []string) []byte {
	msg := op.AppendSigned(nil, o)
	held := func(k string) *sig.Signature {
		for _, s := range signers {
			if s == k && k != "" {
				v := n.Keys.Get(k).Sign(msg)
				return &v
			}
		}
		v := n.Keys.Get(m.Key).Sign(msg)
		return &v
	}
	var root []op.RootSig
	var sigs []*sig.Signature
	if o.Author.IsRoot() {
		root = []op.RootSig{{Index: 0, Sig: held(m.Key)}}
	} else {
		sigs = append(sigs, held(m.Key))
	}
	for len(sigs) < o.Roles() {
		sigs = append(sigs, held(m.Co))
	}
	return op.AppendEnvelope(nil, o, root, sigs)
}

func (n *Net) regenerate(m SOp, t uint64) ([]byte, error) {
	c := n.S.Control()
	anchors := make([]op.Anchor, len(c.Anchors))
	for i, a := range c.Anchors {
		k := n.S.Key(a.Freshness)
		anchors[i] = op.Anchor{Validator: a.Validator, Freshness: op.PubKey{Alg: k.Alg, Bytes: append([]byte(nil), k.Raw()...)}}
	}
	r := &regen.Record{Number: c.Regenesis + 1, ChainID: chainIDs[n.ch], AppVersion: c.AppVersion, Anchors: must(op.NewAnchors(anchors...)),
		Height: n.height, AppHash: n.S.AppHash(), GenesisTime: t}
	r.RootSigs = []regen.RootSig{{Index: 0, Sig: n.Keys.Get(m.Key).Sign(r.Message())}}
	tx := r.Append(nil)
	if err := r.Verify(n.S, n.last); err != nil {
		return tx, err
	}
	r.Apply(n.S)
	n.chain = fold.NewReplica(n.S, fold.Ed25519P256{}, t)
	return tx, nil
}

func (n *Net) track(m SOp) {
	switch m.K {
	case "grant":
		if n.subj[m.Subj] == "" {
			n.subj[m.Subj], n.first[m.Subj] = m.Co, m.Co
		}
	case "rotate":
		n.subj[m.By] = m.Co
	case "rootKeys":
		n.root = m.Co
	case "regen":
		n.ch++
	}
}
