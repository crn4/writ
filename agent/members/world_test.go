package members

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const start = 1_800_000_000

type sent struct {
	to netip.AddrPort
	b  []byte
}

type world struct {
	t        *testing.T
	chain    []byte
	s        *state.State
	f        *fold.Fold
	now      uint64
	wall     time.Time
	keys     map[string]sig.PrivateKey
	counters map[string]uint64
	eras     map[string]op.EraRef
	facts    map[string]op.FactRef
	wg       byte
	self     string
	sent     []sent
	acts     []Activity
	reg      *Registry
	toggles  []bool
	log      []string
}

func key(name string) sig.PrivateKey {
	seed := sha256.Sum256([]byte(name))
	k, err := sig.NewPrivateKey(sig.Ed25519, seed[:])
	if err != nil {
		panic(err)
	}
	return k
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func path(s string) op.Path { return must(op.NewPath(strings.Split(s, "/")...)) }

func newWorld(t *testing.T, chain string, cfg Config) *world {
	t.Helper()
	w := &world{t: t, chain: []byte(chain), now: start, wall: time.Unix(start, 0), keys: map[string]sig.PrivateKey{},
		counters: map[string]uint64{}, eras: map[string]op.EraRef{}, facts: map[string]op.FactRef{}, self: "s1"}
	p := params.Default()
	s, err := state.New(&state.Genesis{ChainID: w.chain, Params: p, RootKeys: []op.PubKey{w.pub("root")}, Threshold: 1,
		Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: w.pub("anchor")}}})
	if err != nil {
		t.Fatal(err)
	}
	s.Commit()
	w.s, w.f = s, fold.New(s, fold.Ed25519P256{})
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	cs := must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area}, op.Cap{Action: op.ActPool, Area: area},
		op.Cap{Action: op.ActGrant, Area: area}, op.Cap{Action: op.ActEnrollOwn, Area: area}))
	w.ok(w.send("root", "", op.KindGrant, []string{"A"}, func(b *op.Body) {
		b.Grant = op.Grant{Subject: w.pub("A"), Label: []byte("a"), Caps: cs, NodeLimit: 20, DeviceLimit: 20, FactLimit: 200,
			Term: start + 30*params.Day}
	}))
	w.eras["a"] = op.EraRef{Counter: 1}
	own := must(op.NewCaps(op.Cap{Action: op.ActEnrollOwn, Area: area}, op.Cap{Action: op.ActRule, Area: area}))
	w.ok(w.send("A", "a", op.KindGrant, []string{"U"}, func(b *op.Body) {
		b.Grant = op.Grant{Subject: w.pub("U"), Label: []byte("u"), Caps: own, NodeLimit: 2, DeviceLimit: 2, FactLimit: 20,
			Term: start + 20*params.Day}
	}))
	w.eras["u"] = op.EraRef{Author: w.pub("A").ID(), Counter: w.counters["A"]}
	w.enroll("s1", "t1/srv")
	w.enroll("s2", "t1/srv")
	w.enroll("s3", "t1/other")
	w.ok(w.send("U", "u", op.KindEnroll, []string{"lap"}, func(b *op.Body) {
		w.wg++
		b.Enroll = op.Enroll{Node: w.pub("lap"), WireGuard: [32]byte{w.wg}, Owner: op.Owner{Personal: true, Subject: w.pub("U").ID()},
			Name: []byte("lap"), Tags: must(op.NewPaths(path("t1/lap")))}
	}))
	w.facts["lap"] = w.last("U")
	w.pool("p1", 2, "t1/ci")
	w.pool("p2", 1, "t1/ci2")
	w.allow("A", "a", "allow1", "t1/ci", op.Tag{Path: path("t1/srv")})
	w.allow("A", "a", "allow2", "t1/ci2", op.Tag{Path: path("t1/srv")})
	w.allow("U", "u", "allowU", "t1/ci", op.Tag{Kind: op.UserTag, Subject: w.pub("U").ID()})
	if cfg.MaxMembers == 0 {
		cfg = Config{MaxMembers: 8, Deny: 128, Queue: 8, Idle: 5 * time.Minute}
	}
	node := w.keys["s1"]
	reg, err := New(cfg, Deps{Now: func() time.Time { return time.Unix(int64(w.now), 0) }, Wall: func() time.Time { return w.wall },
		Node: &node, Send: func(to netip.AddrPort, b []byte) { w.sent = append(w.sent, sent{to, b}) },
		Activity: func(dst []Activity) []Activity { return append(dst, w.acts...) }, Receive: func(on bool) { w.toggles = append(w.toggles, on) },
		Log: slog.New(removals{w})})
	if err != nil {
		t.Fatal(err)
	}
	w.reg = reg
	return w
}

type removals struct{ w *world }

func (h removals) Enabled(context.Context, slog.Level) bool { return true }

func (h removals) Handle(_ context.Context, r slog.Record) error {
	if r.Message == "pool member removed" {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "reason" {
				h.w.log = append(h.w.log, a.Value.String())
			}
			return true
		})
	}
	return nil
}

func (h removals) WithAttrs([]slog.Attr) slog.Handler { return h }

func (h removals) WithGroup(string) slog.Handler { return h }

func (w *world) ok(err error) {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) pub(name string) op.PubKey {
	k, ok := w.keys[name]
	if !ok {
		k = key(name)
		w.keys[name] = k
	}
	p := k.Public()
	return must(op.NewPubKey(sig.Ed25519, p.AppendBytes(nil)))
}

func (w *world) last(author string) op.FactRef {
	return op.FactRef{Author: w.pub(author).ID(), Counter: w.counters[author]}
}

func (w *world) send(author, era string, kind op.Kind, cosign []string, body func(*op.Body)) error {
	w.t.Helper()
	o := op.Op{ChainID: w.chain, NotAfter: w.now + params.Day, Kind: kind}
	if author != "root" {
		o.Author = w.pub(author).ID()
	}
	if era != "" {
		o.HasEra, o.Era = true, w.eras[era]
	}
	if !kind.IsRevoke() {
		o.Counter = w.counters[author] + 1
	}
	body(&o.Body)
	msg := op.AppendSigned(nil, &o)
	var root []op.RootSig
	signers := cosign
	if author == "root" {
		k := w.keys["root"]
		rs := must(k.Sign(rand.Reader, msg))
		root = []op.RootSig{{Index: 0, Sig: &rs}}
	} else {
		signers = append([]string{author}, cosign...)
	}
	sigs := make([]*sig.Signature, len(signers))
	for i, name := range signers {
		w.pub(name)
		k := w.keys[name]
		s := must(k.Sign(rand.Reader, msg))
		sigs[i] = &s
	}
	enc := op.AppendEnvelope(nil, &o, root, sigs)
	var e op.Envelope
	lim := w.s.Control().Params.Limits
	if err := e.Decode(enc, &lim); err != nil {
		return err
	}
	if err := w.f.Apply(&e, w.now); err != nil {
		return err
	}
	w.s.Commit()
	if !kind.IsRevoke() {
		w.counters[author] = o.Counter
	}
	return nil
}

func (w *world) enroll(name, tag string) {
	w.t.Helper()
	w.wg++
	wg := w.wg
	w.ok(w.send("A", "a", op.KindEnroll, []string{name}, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: w.pub(name), WireGuard: [32]byte{wg}, Owner: op.Owner{Area: path("t1")}, Name: []byte(name),
			Tags: must(op.NewPaths(path(tag)))}
	}))
	w.facts[name] = w.last("A")
}

func (w *world) pool(name string, limit uint32, tag string) {
	w.t.Helper()
	w.ok(w.send("A", "a", op.KindPool, []string{name}, func(b *op.Body) {
		b.Pool = op.Pool{Key: w.pub(name), Tags: must(op.NewPaths(path(tag))), Owner: path("t1"), MemberLimit: limit}
	}))
	w.facts[name] = w.last("A")
}

func (w *world) allow(author, era, name, src string, dst op.Tag) {
	w.t.Helper()
	w.ok(w.send(author, era, op.KindAssert, nil, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path(src)}, Destination: dst,
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	}))
	w.facts[name] = w.last(author)
}

func (w *world) retire(name string) {
	w.t.Helper()
	w.ok(w.send("A", "a", op.KindRetire, nil, func(b *op.Body) { b.Retire = op.Retire{Node: w.facts[name]} }))
}

func (w *world) retract(name string) {
	w.t.Helper()
	w.ok(w.send("A", "a", op.KindRetract, nil, func(b *op.Body) { b.Retract = op.Retract{Facts: must(op.NewFactRefs(w.facts[name]))} }))
}

func (w *world) fid(name string) state.FID {
	f, ok := w.s.FactByRef(w.facts[name])
	if !ok {
		w.t.Fatalf("no fact %s", name)
	}
	return f
}

func (w *world) view() View {
	w.t.Helper()
	tbl := access.NewBuilder().Build(w.s, w.now)
	self := w.fid(w.self)
	base, err := dataplane.Build(w.s, tbl, self, nil)
	if err != nil {
		base = &dataplane.Config{Self: self, Network: w.s.Params().NetworkPrefix}
		base.Index()
	}
	return View{State: w.s, Table: tbl, Self: self, Base: base}
}

func (w *world) attach() *dataplane.Config {
	w.t.Helper()
	return w.reg.Attach(w.view())
}

type member struct {
	key    sig.PrivateKey
	d      delegation.Delegation
	poolBy sig.PrivateKey
}

func (w *world) delegate(pool, name string, wg byte, life uint64) *member {
	w.t.Helper()
	w.pub(pool)
	m := &member{key: key(name), poolBy: w.keys[pool]}
	mp := m.key.Public()
	m.d = delegation.Delegation{ChainID: w.chain, Pool: w.pub(pool), Member: must(op.NewPubKey(sig.Ed25519, mp.AppendBytes(nil))),
		WireGuard: [32]byte{0xee, wg}, NotAfter: w.now + life, TrustHeight: 1, Label: []byte("job " + name)}
	w.ok(m.d.Sign(&m.poolBy, rand.Reader))
	return m
}

func (m *member) introduce(t *testing.T) []byte {
	t.Helper()
	return m.introduceWith(t, intro.MAC{1})
}

func (m *member) introduceWith(t *testing.T, cookie intro.MAC) []byte {
	t.Helper()
	return m.introduceNonce(t, cookie, intro.Nonce{3})
}

func (m *member) introduceNonce(t *testing.T, cookie intro.MAC, nonce intro.Nonce) []byte {
	t.Helper()
	return must(intro.AppendIntroduce(nil, &cookie, &nonce, &m.d, &m.key, rand.Reader))
}

func (m *member) id() op.KeyID { return m.d.Member.ID() }

var src = netip.MustParseAddrPort("198.51.100.7:40000")

func request(b []byte) intro.Request {
	var r intro.Request
	r.From, r.Size = src, uint16(copy(r.Buf[:], b))
	return r
}

func (w *world) deliver(b []byte) {
	w.t.Helper()
	w.reg.queue <- request(b)
	w.settle()
}

func (w *world) settle() {
	w.t.Helper()
	w.reg.Admit()
	deadline := time.After(5 * time.Second)
	for len(w.reg.pending) > 0 {
		select {
		case <-w.reg.Ready():
			w.reg.Admit()
		case <-deadline:
			w.t.Fatal("a verification did not finish")
		}
	}
}

func (w *world) has(m *member) bool {
	id := m.id()
	return w.reg.find(&id) >= 0
}
