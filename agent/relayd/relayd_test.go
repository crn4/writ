package relayd

import (
	"crypto/rand"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/nodes"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const chainID = "writ-test"

var t0 = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func ap(s string) netip.AddrPort { return netip.MustParseAddrPort(s) }

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func pub(k *sig.PrivateKey) op.PubKey {
	p := k.Public()
	return must(op.NewPubKey(p.Alg(), p.AppendBytes(nil)))
}

func path(labels ...string) op.Path { return must(op.NewPath(labels...)) }

type world struct {
	t                       testing.TB
	root, admin             sig.PrivateKey
	cli, srv, far, stranger sig.PrivateKey
	chain                   *fold.Chain
	state                   *state.State
	now                     uint64
	counter                 uint64
	refs                    map[string]op.FactRef
}

func newWorld(t testing.TB) *world {
	w := &world{t: t, now: uint64(t0.Unix()), refs: map[string]op.FactRef{}}
	for _, k := range []*sig.PrivateKey{&w.root, &w.admin, &w.cli, &w.srv, &w.far, &w.stranger} {
		*k = must(sig.GenerateKey(sig.Ed25519, rand.Reader))
	}
	fk := must(sig.GenerateKey(sig.Ed25519, rand.Reader))
	g := genesis.Genesis{ChainID: chainID, Time: w.now, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(pub(&w.root))},
		Anchors: []genesis.Anchor{{Validator: strings.Repeat("ab", 32), Freshness: genesis.KeyOf(pub(&fk))}}}
	g.Params.NetworkPrefix = params.ULA{0xfd, 1, 2, 3, 4, 5}
	s, err := g.State()
	if err != nil {
		t.Fatal(err)
	}
	w.chain, w.state = fold.NewChain(s, fold.Ed25519P256{}, w.now), s
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: pub(&w.admin), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 8, DeviceLimit: 8,
		FactLimit: 20, Term: w.now + 30*params.Day}
	txs := [][]byte{w.sign(&grant, true)}
	for i, n := range []struct {
		name string
		k    *sig.PrivateKey
	}{{"cli", &w.cli}, {"srv", &w.srv}, {"far", &w.far}} {
		txs = append(txs, w.admitted(op.KindEnroll, n.name, func(b *op.Body) {
			b.Enroll = op.Enroll{Node: pub(n.k), WireGuard: [32]byte{byte(i + 1)}, Owner: op.Owner{Area: path("t1")}, Name: []byte(n.name),
				Tags: must(op.NewPaths(path("t1", n.name)))}
		}, n.k))
	}
	txs = append(txs, w.admitted(op.KindAssert, "allow", func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoUDP, Low: 1, High: 65535})), Prefixes: must(op.NewPrefixes())}}
	}))
	w.block(txs...)
	return w
}

func (w *world) sign(o *op.Op, root bool, extra ...*sig.PrivateKey) []byte {
	o.ChainID, o.NotAfter = []byte(chainID), w.now+params.Day
	lim := params.Default().Limits
	d := must(draft.New(o, op.KeyID{}, &lim))
	if root {
		if err := d.SignRoot(&w.root, 0, 1, rand.Reader); err != nil {
			w.t.Fatal(err)
		}
	}
	for _, k := range append([]*sig.PrivateKey{&w.admin}, extra...) {
		if _, err := d.Sign(k, rand.Reader); err != nil {
			w.t.Fatal(err)
		}
	}
	return must(d.AppendEnvelope(nil, 1))
}

func (w *world) admitted(kind op.Kind, name string, body func(*op.Body), extra ...*sig.PrivateKey) []byte {
	w.counter++
	o := op.Op{Author: pub(&w.admin).ID(), HasEra: true, Era: op.EraRef{Counter: 1}, Counter: w.counter, Kind: kind}
	body(&o.Body)
	w.refs[name] = op.FactRef{Author: o.Author, Counter: w.counter}
	return w.sign(&o, false, extra...)
}

func (w *world) block(txs ...[]byte) {
	w.now++
	errs := make([]error, len(txs))
	if _, err := w.chain.Finalize(txs, w.now, errs); err != nil {
		w.t.Fatal(err)
	}
	for i, err := range errs {
		if err != nil {
			w.t.Fatalf("tx %d: %v", i, err)
		}
	}
}

func (w *world) retire(k *sig.PrivateKey, name string) []byte {
	o := op.Op{ChainID: []byte(chainID), NotAfter: w.now + params.Day, Author: pub(k).ID(), Counter: 1, Kind: op.KindRetire}
	o.Body.Retire = op.Retire{Node: w.refs[name]}
	lim := params.Default().Limits
	d := must(draft.New(&o, op.KeyID{}, &lim))
	if _, err := d.Sign(k, rand.Reader); err != nil {
		w.t.Fatal(err)
	}
	return must(d.AppendEnvelope(nil, 1))
}

func (w *world) directory() *nodes.Directory { return nodes.Build(w.state, w.chain.Table(), nil) }

type peer struct {
	k    *sig.PrivateKey
	addr netip.AddrPort
}

type rig struct {
	*world
	s    *Server
	at   time.Time
	out  []byte
	c, v peer
}

func newRig(t testing.TB) *rig {
	r := &rig{world: newWorld(t), at: t0, out: make([]byte, 0, relay.Size)}
	r.c, r.v = peer{&r.cli, ap("198.51.100.1:51820")}, peer{&r.srv, ap("203.0.113.2:40000")}
	cfg := Config{ChainID: []byte(chainID), Epoch: 30 * time.Second, Session: 2 * time.Minute, MaxPacket: 1500, NodeRate: 100, NodeBytes: 100 * 1500,
		HelloRate: 1000, RegisterRate: 1000, Buckets: 64, SourceShare: 1, SourceFloor: 1, Now: func() time.Time { return r.at }}
	copy(cfg.Secret[:], "secret")
	r.s = must(New(cfg))
	if _, err := r.s.Apply(r.directory()); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rig) challenge(from netip.AddrPort) relay.Nonce {
	r.t.Helper()
	b, to := r.s.Handle(relay.AppendHello(nil), from, r.out)
	n, ok := relay.ParseChallenge(b)
	if !ok || to != from {
		r.t.Fatalf("no challenge for %v: %x %v", from, b, to)
	}
	return n
}

func (r *rig) registration(k *sig.PrivateKey, n relay.Nonce) []byte {
	reg := relay.Register{Node: pub(k), Nonce: n}
	if err := reg.Sign(k, []byte(chainID), rand.Reader); err != nil {
		r.t.Fatal(err)
	}
	return reg.Append(nil)
}

func (r *rig) register(p peer) bool {
	r.t.Helper()
	b, _ := r.s.Handle(r.registration(p.k, r.challenge(p.addr)), p.addr, r.out)
	_, ok := relay.ParseAck(b)
	return ok
}

func wg(n int) []byte {
	p := make([]byte, n)
	p[0] = 4
	return p
}

func (r *rig) send(from peer, to *sig.PrivateKey, n int) ([]byte, netip.AddrPort) {
	id := pub(to).ID()
	return r.s.Handle(append(relay.AppendHeader(nil, &id), wg(n)...), from.addr, r.out)
}

func (r *rig) forwards(from, to peer) bool {
	r.t.Helper()
	b, dst := r.send(from, to.k, 64)
	if b == nil {
		return false
	}
	id, p, ok := relay.ParseData(b, 1500)
	if !ok || *id != pub(from.k).ID() || len(p) != 64 || dst != to.addr {
		r.t.Fatalf("forwarded %x to %v", b, dst)
	}
	return true
}

func TestForwardsLinkedPairsBothWays(t *testing.T) {
	r := newRig(t)
	if r.forwards(r.c, r.v) {
		t.Fatal("forwarded before registration")
	}
	if !r.register(r.c) {
		t.Fatal("client not registered")
	}
	if r.forwards(r.c, r.v) {
		t.Fatal("forwarded to an unregistered destination")
	}
	if !r.register(r.v) {
		t.Fatal("server not registered")
	}
	if !r.forwards(r.c, r.v) || !r.forwards(r.v, r.c) {
		t.Fatal("a linked pair is not forwarded in both directions")
	}
}

func TestRefuses(t *testing.T) {
	r := newRig(t)
	r.register(r.c)
	r.register(r.v)
	far := peer{&r.far, ap("192.0.2.9:1")}
	if !r.register(far) {
		t.Fatal("a node in force without flows cannot register")
	}
	if r.forwards(r.c, far) || r.forwards(far, r.c) {
		t.Fatal("forwarded between nodes without a permitted flow")
	}
	if b, _ := r.send(r.c, &r.stranger, 64); b != nil {
		t.Fatal("forwarded to a node that is not in the state")
	}
	stranger := peer{&r.stranger, ap("192.0.2.10:1")}
	if r.register(stranger) {
		t.Fatal("a key that is not a node in force registered")
	}
	spoof := ap("192.0.2.11:1")
	if b, _ := r.s.Handle(r.registration(&r.cli, r.challenge(r.c.addr)), spoof, r.out); b != nil {
		t.Fatal("a challenge answered from another address registered")
	}
	if b, _ := r.s.Handle(r.registration(&r.srv, r.challenge(spoof)), spoof, r.out); b == nil {
		t.Fatal("a fresh registration failed")
	}
	r.register(r.v)
	foreign := relay.Register{Node: pub(&r.cli), Nonce: r.challenge(r.c.addr)}
	if err := foreign.Sign(&r.cli, []byte("writ-other"), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if b, _ := r.s.Handle(foreign.Append(nil), r.c.addr, r.out); b != nil {
		t.Fatal("a registration for another chain was accepted")
	}
	stolen := relay.Register{Node: pub(&r.cli), Nonce: r.challenge(r.c.addr)}
	if err := stolen.Sign(&r.srv, []byte(chainID), rand.Reader); err != nil {
		t.Fatal(err)
	}
	if b, _ := r.s.Handle(stolen.Append(nil), r.c.addr, r.out); b != nil {
		t.Fatal("a registration signed by another key was accepted")
	}
	for name, n := range map[string]int{"short": relay.MinPacket - 1, "long": 1501} {
		if b, _ := r.send(r.c, &r.srv, n); b != nil {
			t.Fatalf("%s packet forwarded", name)
		}
	}
	id := pub(&r.srv).ID()
	bad := append(relay.AppendHeader(nil, &id), wg(64)...)
	bad[relay.HeaderSize] = 9
	if b, _ := r.s.Handle(bad, r.c.addr, r.out); b != nil {
		t.Fatal("a packet that is not WireGuard was forwarded")
	}
	if b, _ := r.s.Handle(append(relay.AppendHeader(nil, &id), wg(64)...), ap("192.0.2.12:1"), r.out); b != nil {
		t.Fatal("forwarded from an unregistered address")
	}
	for _, m := range [][]byte{relay.AppendHello(nil), r.registration(&r.cli, relay.Nonce{1})} {
		if b, _ := r.s.Handle(m, ap("192.0.2.13:1"), r.out); len(b) > len(m) {
			t.Fatalf("answered %d bytes to %d from an unregistered address", len(b), len(m))
		}
	}
}

func TestChallengeExpires(t *testing.T) {
	r := newRig(t)
	n := r.challenge(r.c.addr)
	r.at = r.at.Add(31 * time.Second)
	if b, _ := r.s.Handle(r.registration(&r.cli, n), r.c.addr, r.out); b == nil {
		t.Fatal("a challenge from the previous epoch refused")
	}
	r.at = r.at.Add(61 * time.Second)
	if b, _ := r.s.Handle(r.registration(&r.cli, n), r.c.addr, r.out); b != nil {
		t.Fatal("an expired challenge accepted")
	}
}

func TestSessionExpiresAndMoves(t *testing.T) {
	r := newRig(t)
	r.register(r.c)
	r.register(r.v)
	r.at = r.at.Add(3 * time.Minute)
	if r.forwards(r.c, r.v) {
		t.Fatal("forwarded on an expired session")
	}
	r.register(r.c)
	r.register(r.v)
	moved := peer{&r.cli, ap("198.51.100.99:1")}
	if !r.register(moved) {
		t.Fatal("re-registration from a new address failed")
	}
	if r.forwards(r.c, r.v) {
		t.Fatal("the old address still sends after the node moved")
	}
	if !r.forwards(moved, r.v) || !r.forwards(r.v, moved) {
		t.Fatal("the moved node is not forwarded")
	}
	taker := peer{&r.far, moved.addr}
	r.register(taker)
	if r.forwards(r.v, moved) {
		t.Fatal("a session survived its address being taken by another node")
	}
}

func TestReviewOnTableChange(t *testing.T) {
	r := newRig(t)
	r.register(r.c)
	r.register(r.v)
	r.block(r.admitted(op.KindRetract, "retract", func(b *op.Body) { b.Retract = op.Retract{Facts: must(op.NewFactRefs(r.refs["allow"]))} }))
	r.s.Apply(r.directory())
	if r.forwards(r.c, r.v) {
		t.Fatal("forwarded after the Allow was retracted")
	}
	r.block(r.retire(&r.srv, "srv"))
	r.s.Apply(r.directory())
	r.s.Handle(relay.AppendHello(nil), r.c.addr, r.out)
	if _, ok := r.s.byAddr[r.v.addr]; ok {
		t.Fatal("a session of a node out of force survived the review")
	}
	if _, ok := r.s.byAddr[r.c.addr]; !ok {
		t.Fatal("the review dropped a node in force")
	}
	r.s.Stale()
	if b, _ := r.s.Handle(relay.AppendHello(nil), r.c.addr, r.out); b != nil {
		t.Fatal("a stale relay answered")
	}
}

func TestRates(t *testing.T) {
	r := newRig(t)
	r.s.cfg.NodeBytes = 10 * 1488
	r.register(r.c)
	r.register(r.v)
	sent := 0
	for range 1000 {
		if r.forwards(r.c, r.v) {
			sent++
		}
	}
	if sent != 100 {
		t.Fatalf("%d packets forwarded at once, want the burst of 100", sent)
	}
	if !r.forwards(r.v, r.c) {
		t.Fatal("a flooding node starved its peer's direction")
	}
	r.at = r.at.Add(100 * time.Millisecond)
	if !r.forwards(r.c, r.v) {
		t.Fatal("the rate does not refill")
	}
	r.at = r.at.Add(time.Second)
	for range 30 {
		if b, _ := r.send(r.c, &r.srv, 1488); b == nil {
			break
		}
	}
	if b, _ := r.send(r.c, &r.srv, 1488); b != nil {
		t.Fatal("bytes above the rate forwarded")
	}
	moved := peer{&r.cli, ap("198.51.100.1:51821")}
	if !r.register(moved) {
		t.Fatal("re-registration from a new port failed")
	}
	if b, _ := r.send(moved, &r.srv, 1488); b != nil {
		t.Fatal("moving to a new port refilled the budget")
	}
	r.register(peer{&r.far, moved.addr})
	again := peer{&r.cli, ap("198.51.100.1:51822")}
	if !r.register(again) {
		t.Fatal("re-registration after the address was taken failed")
	}
	if b, _ := r.send(again, &r.srv, 1488); b != nil {
		t.Fatal("losing the address to another node refilled the budget")
	}
	r.s.cfg.HelloRate = 1
	r.s.limits()
	if b, _ := r.s.Handle(relay.AppendHello(nil), r.c.addr, r.out); b == nil {
		t.Fatal("the first hello refused")
	}
	if b, _ := r.s.Handle(relay.AppendHello(nil), r.c.addr, r.out); b == nil {
		t.Fatal("the bucket's floor refused")
	}
	if b, _ := r.s.Handle(relay.AppendHello(nil), r.c.addr, r.out); b != nil {
		t.Fatal("hellos above the rate and the floor answered")
	}
}

func TestSpoofedBucketLeavesTheGlobalRate(t *testing.T) {
	r := newRig(t)
	r.s.cfg.HelloRate = 10
	r.s.limits()
	for i := range 10 {
		r.s.Handle(relay.AppendHello(nil), netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 5, 0, byte(i)}), 9), r.out)
	}
	r.at = r.at.Add(50 * time.Millisecond)
	for i := range 10 {
		r.s.Handle(relay.AppendHello(nil), netip.AddrPortFrom(r.c.addr.Addr(), uint16(i)), r.out)
	}
	r.at = r.at.Add(60 * time.Millisecond)
	if b, _ := r.s.Handle(relay.AppendHello(nil), r.c.addr, r.out); b == nil {
		t.Fatal("hellos spoofed in a node's address kept it from a global token")
	}
}

func TestHelloFloodLeavesRegistrations(t *testing.T) {
	r := newRig(t)
	n := r.challenge(r.c.addr)
	for i := range 5000 {
		r.s.Handle(relay.AppendHello(nil), netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i)), r.out)
		r.s.Handle(r.registration(&r.stranger, relay.Nonce{byte(i)}), netip.AddrPortFrom(r.c.addr.Addr(), uint16(i)), r.out)
		r.s.Handle(r.registration(&r.far, relay.Nonce{byte(i)}), netip.AddrPortFrom(r.c.addr.Addr(), uint16(i)), r.out)
	}
	if b, _ := r.s.Handle(r.registration(&r.cli, n), r.c.addr, r.out); b == nil {
		t.Fatal("a flood of hellos and unanswerable registrations blocked a registration")
	}
	r.at = r.at.Add(time.Second)
	r.s.cfg.RegisterRate = 1
	r.s.limits()
	r.register(r.v)
	if r.register(r.v) {
		t.Fatal("registrations above the rate accepted")
	}
}

func TestHelloFloodLeavesNewNodes(t *testing.T) {
	for _, c := range []struct {
		name  string
		flood func(i int) netip.AddrPort
	}{
		{"one source", func(i int) netip.AddrPort { return netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(i)) }},
		{"one IPv6 /48", func(i int) netip.AddrPort {
			return netip.AddrPortFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, 6: byte(i), 14: byte(i >> 8), 15: byte(i)}), 1)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.s.cfg.HelloRate = 50
			r.s.limits()
			answered := 0
			for second := range 5 {
				for i := range 2000 {
					r.s.Handle(relay.AppendHello(nil), c.flood(second*2000+i), r.out)
				}
				b, _ := r.s.Handle(relay.AppendHello(nil), r.c.addr, r.out)
				if n, ok := relay.ParseChallenge(b); ok {
					if b, _ := r.s.Handle(r.registration(&r.cli, n), r.c.addr, r.out); b != nil {
						answered++
					}
				}
				r.at = r.at.Add(time.Second)
			}
			if answered == 0 {
				t.Fatal("a flood of hellos kept a new node from registering for 5 s")
			}
		})
	}
}

func TestRegistrationsStayWithinTheGlobalRate(t *testing.T) {
	r := newRig(t)
	r.s.cfg.RegisterRate, r.s.cfg.SourceShare = 20, 1.0/16
	r.s.limits()
	accepted := 0
	for i := range 400 {
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 7, byte(i >> 8), byte(i)}), 9)
		n := r.challenge(from)
		if b, _ := r.s.Handle(r.registration(&r.cli, n), from, r.out); b != nil {
			accepted++
		}
	}
	if accepted > 20 {
		t.Fatalf("%d registrations from 400 sources within one second, the global rate is 20", accepted)
	}
	if accepted == 0 {
		t.Fatal("no registration accepted")
	}
	r.at = r.at.Add(time.Minute)
	r.s.limits()
	flooder := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.9"), 9)
	n := r.s.nonce(flooder, r.s.epoch(r.at))
	for range 200 {
		r.s.Handle(r.registration(&r.far, n), flooder, r.out)
	}
	if b, _ := r.s.Handle(r.registration(&r.cli, r.challenge(r.c.addr)), r.c.addr, r.out); b == nil {
		t.Fatal("one source's registrations took every other source's turn")
	}
}

func TestFloorUnderASpreadFlood(t *testing.T) {
	r := newRig(t)
	r.s.cfg.HelloRate = 50
	r.s.limits()
	own := r.s.bucket(r.c.addr)
	var flood []netip.AddrPort
	for i := 0; len(flood) < 60 && i < 1000; i++ {
		a := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 6, byte(i >> 8), byte(i)}), 9)
		if r.s.bucket(a) != own {
			flood = append(flood, a)
		}
	}
	if len(flood) < 60 {
		t.Fatal("every address falls into the honest node's bucket")
	}
	answered := 0
	for range 5 {
		for range 10 {
			for _, a := range flood {
				r.s.Handle(relay.AppendHello(nil), a, r.out)
			}
		}
		if b, _ := r.s.Handle(relay.AppendHello(nil), r.c.addr, r.out); b != nil {
			answered++
		}
		r.at = r.at.Add(time.Second)
	}
	if answered < 4 {
		t.Fatalf("a source outside the flooded buckets got %d of 5 hellos answered once the global rate was spent", answered)
	}
}

func TestHelloCeiling(t *testing.T) {
	r := newRig(t)
	r.s.cfg.HelloRate = 100
	r.s.limits()
	answered := 0
	for i := range 20000 {
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 8, byte(i >> 8), byte(i)}), 9)
		if b, _ := r.s.Handle(relay.AppendHello(nil), from, r.out); b != nil {
			answered++
		}
	}
	if limit := 100 + 64*1; answered > limit {
		t.Fatalf("%d hellos answered in one second, more than the rate and every bucket's floor (%d)", answered, limit)
	}
	from := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 1)
	one := 0
	r.at = r.at.Add(time.Second)
	r.s.limits()
	for range 1000 {
		if b, _ := r.s.Handle(relay.AppendHello(nil), from, r.out); b != nil {
			one++
		}
	}
	if one > 100+1 {
		t.Fatalf("one source got %d hellos answered, more than the rate and its floor", one)
	}
}

func TestMappedAddresses(t *testing.T) {
	r := newRig(t)
	mapped := netip.AddrPortFrom(netip.AddrFrom16(r.c.addr.Addr().As16()), r.c.addr.Port())
	b, to := r.s.Handle(relay.AppendHello(nil), mapped, r.out)
	n, ok := relay.ParseChallenge(b)
	if !ok || to != r.c.addr {
		t.Fatalf("challenge to the mapped form %x sent to %v", b, to)
	}
	if b, _ := r.s.Handle(r.registration(&r.cli, n), r.c.addr, r.out); b == nil {
		t.Fatal("a challenge to the mapped form refused from the plain form")
	}
	r.register(r.v)
	id := pub(&r.srv).ID()
	if b, to := r.s.Handle(append(relay.AppendHeader(nil, &id), wg(64)...), mapped, r.out); b == nil || to != r.v.addr {
		t.Fatal("a packet from the mapped form is not forwarded")
	}
}

func TestNoAllocs(t *testing.T) {
	r := newRig(t)
	r.register(r.c)
	r.register(r.v)
	id := pub(&r.srv).ID()
	m := append(relay.AppendHeader(nil, &id), wg(1200)...)
	cid := pub(&r.cli).ID()
	if a := testing.AllocsPerRun(50, func() {
		copy(m[4:], id[:])
		r.at = r.at.Add(time.Second)
		if b, _ := r.s.Handle(m, r.c.addr, r.out); b == nil || [32]byte(b[4:relay.HeaderSize]) != cid {
			t.Fatal("not forwarded")
		}
	}); a != 0 {
		t.Fatalf("%v allocations per forwarded packet", a)
	}
}

func FuzzHandle(f *testing.F) {
	id := op.KeyID{1}
	f.Add(relay.AppendHello(nil), uint16(1))
	f.Add(append(relay.AppendHeader(nil, &id), wg(64)...), uint16(2))
	f.Add([]byte("WRRG\x82\x83\x01"), uint16(3))
	r := newRig(f)
	r.register(r.c)
	r.register(r.v)
	f.Fuzz(func(t *testing.T, b []byte, port uint16) {
		from := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), port)
		out, _ := r.s.Handle(append([]byte(nil), b...), from, r.out)
		if out != nil && !relay.IsData(out) && len(out) > len(b) {
			t.Fatalf("answered %d bytes to %d", len(out), len(b))
		}
		if relay.IsData(out) {
			t.Fatal("forwarded from an unregistered address")
		}
	})
}

func BenchmarkForward(b *testing.B) {
	r := newRig(b)
	r.s.cfg.NodeRate, r.s.cfg.NodeBytes = 1e12, 1e15
	r.register(r.c)
	r.register(r.v)
	id := pub(&r.srv).ID()
	m := append(relay.AppendHeader(nil, &id), wg(1200)...)
	b.ReportAllocs()
	for b.Loop() {
		copy(m[4:], id[:])
		r.s.Handle(m, r.c.addr, r.out)
	}
}
