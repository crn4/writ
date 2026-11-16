package anchor

import (
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

func testEndpoint(last byte, port uint16) op.Endpoint {
	return op.Endpoint{Addr: op.Address{Addr: [16]byte{203, 0, 113, last}, Size: 4}, Port: port, P2PPort: port + 1, NodeID: [20]byte{0xab, last, byte(port >> 8), byte(port)}}
}

func rules1Net(t *testing.T, n int) *testNet {
	t.Helper()
	w := newNet(t, n)
	w.app.chain.Implements(1)
	T := w.time + 15
	if res := w.block(w.upgrade(1, T, 1)); res.TxResults[0].Code != 0 {
		t.Fatalf("Upgrade refused: %s", res.TxResults[0].Log)
	}
	w.block()
	w.block()
	if w.app.s.Version(w.app.time) != 1 {
		t.Fatalf("rules %d at the head", w.app.s.Version(w.app.time))
	}
	return w
}

type newAnchor struct {
	validator, freshness sig.PrivateKey
	endpoint             op.Endpoint
}

func addressed(t *testing.T, name string, ep op.Endpoint) newAnchor {
	return newAnchor{key(t, name+" validator"), key(t, name+" freshness"), ep}
}

func (n *newAnchor) op() op.Anchor {
	return op.Anchor{Validator: validatorOf(&n.validator), Freshness: pub(&n.freshness), HasEndpoint: true, Endpoint: n.endpoint}
}

func (w *testNet) mustBlock(txs ...[]byte) {
	w.t.Helper()
	for i, r := range w.block(txs...).TxResults {
		if r.Code != 0 {
			w.t.Fatalf("operation %d refused: %s", i, r.Log)
		}
	}
}

func filterOK(a *App, path string) bool {
	res, err := a.Query(ctx, &abci.RequestQuery{Path: path})
	return err == nil && res.Code == 0
}

func addrPath(ip string) string { return filterAddr + ip }

func idPath(id [20]byte) string { return filterID + hex.EncodeToString(id[:]) }

func TestPeersAreIPLiteralsAndInboundIsCapped(t *testing.T) {
	id := strings.Repeat("ab", 20)
	for _, c := range []struct {
		name string
		edit func(*NodeConfig)
		ok   bool
	}{
		{"an IPv4 peer", func(c *NodeConfig) { c.Peers = []string{id + "@192.0.2.1:26656"} }, true},
		{"an IPv6 peer", func(c *NodeConfig) { c.Peers = []string{id + "@[2001:db8::1]:26656"} }, true},
		{"a host name", func(c *NodeConfig) { c.Peers = []string{id + "@anchor.example:26656"} }, false},
		{"an IPv6 zone", func(c *NodeConfig) { c.Peers = []string{id + "@[fe80::1%eth0]:26656"} }, false},
		{"an IPv4-mapped IPv6 address", func(c *NodeConfig) { c.Peers = []string{id + "@[::ffff:192.0.2.1]:26656"} }, false},
		{"no node ID", func(c *NodeConfig) { c.Peers = []string{"192.0.2.1:26656"} }, false},
		{"a short node ID", func(c *NodeConfig) { c.Peers = []string{id[2:] + "@192.0.2.1:26656"} }, false},
		{"an upper-case node ID", func(c *NodeConfig) { c.Peers = []string{strings.ToUpper(id) + "@192.0.2.1:26656"} }, false},
		{"port zero", func(c *NodeConfig) { c.Peers = []string{id + "@192.0.2.1:0"} }, false},
		{"a scheme", func(c *NodeConfig) { c.Peers = []string{"tcp://" + id + "@192.0.2.1:26656"} }, false},
		{"one inbound peer", func(c *NodeConfig) { c.MaxInboundPeers = 1 }, true},
		{"no inbound peers", func(c *NodeConfig) { c.MaxInboundPeers = 0 }, false},
		{"inbound peers over the cap", func(c *NodeConfig) { c.MaxInboundPeers = maxInboundPeers + 1 }, false},
		{"one introduction", func(c *NodeConfig) { c.MaxIntroductions = 1 }, true},
		{"no introductions", func(c *NodeConfig) { c.MaxIntroductions = 0 }, false},
		{"introductions over the cap", func(c *NodeConfig) { c.MaxIntroductions = maxIntroductions + 1 }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := DefaultNodeConfig(t.TempDir())
			c.edit(&n)
			if err := n.Validate(); (err == nil) != c.ok {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
	for _, local := range []bool{false, true} {
		n := DefaultNodeConfig(t.TempDir())
		n.LocalPeers, n.MaxInboundPeers = local, 7
		cc := n.comet(t.TempDir())
		if !cc.FilterPeers || cc.P2P.MaxNumInboundPeers != 7 {
			t.Fatalf("local %v: filter %v, inbound %d", local, cc.FilterPeers, cc.P2P.MaxNumInboundPeers)
		}
	}
	if d := DefaultNodeConfig(t.TempDir()); d.MaxInboundPeers != 16 || d.MaxIntroductions != 4 {
		t.Fatalf("default inbound peers %d, introductions %d", d.MaxInboundPeers, d.MaxIntroductions)
	}
}

func TestFilterAdmitsTheSetAndPeers(t *testing.T) {
	w := rules1Net(t, 1)
	a := w.app
	peer := strings.Repeat("cd", 20)
	var peerID [20]byte
	hex.Decode(peerID[:], []byte(peer))
	var err error
	if a.peers, err = parsePeers([]string{peer + "@192.0.2.7:26656", peer + "@[2001:db8::7]:26656"}); err != nil {
		t.Fatal(err)
	}
	a.mark()
	b := addressed(t, "b", testEndpoint(2, 26660))
	stranger := testEndpoint(9, 26660)
	type probe struct {
		path string
		ok   bool
	}
	base := []probe{
		{addrPath("192.0.2.7:1234"), true},
		{addrPath("[2001:db8::7]:1234"), true},
		{idPath(peerID), true},
		{addrPath("192.0.2.8:26656"), false},
		{addrPath("203.0.113.9:26661"), false},
		{idPath(stranger.NodeID), false},
		{addrPath("not an address"), false},
		{filterID + "zz", false},
		{filterID + peer[:38], false},
		{"/store", false},
	}
	steps := []struct {
		name  string
		block func()
		b     bool
	}{
		{"before the addition", func() {}, false},
		{"the block adding b", func() { w.mustBlock(w.anchorSet(nil, []op.Anchor{b.op()}, 2, &b.freshness)) }, true},
		{"the next block", func() { w.mustBlock() }, true},
		{"the block removing b", func() { w.mustBlock(w.anchorSet([]op.ValidatorKey{validatorOf(&b.validator)}, nil, 3)) }, true},
		{"a block after the removal", func() { w.mustBlock() }, false},
	}
	for _, s := range steps {
		s.block()
		probes := slices.Concat(base, []probe{
			{addrPath("203.0.113.2:40000"), s.b},
			{addrPath("[::ffff:203.0.113.2]:40000"), s.b},
			{idPath(b.endpoint.NodeID), s.b},
		})
		for _, p := range probes {
			if got := filterOK(a, p.path); got != p.ok {
				t.Errorf("%s: %s admitted %v, want %v", s.name, p.path, got, p.ok)
			}
		}
	}
}

func TestFilterQueryWhileTheAppIsLocked(t *testing.T) {
	w := newNet(t, 1)
	conns := newAppConns(w.app)
	cl, err := conns.NewABCIClient()
	if err != nil {
		t.Fatal(err)
	}
	conns.mtx.Lock()
	defer conns.mtx.Unlock()
	done := make(chan *abci.ResponseQuery, 1)
	go func() {
		res, _ := cl.Query(ctx, &abci.RequestQuery{Path: addrPath("192.0.2.1:1")})
		done <- res
	}()
	select {
	case res := <-done:
		if res == nil || res.Code == 0 {
			t.Fatalf("a stranger: %v", res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the filter query waits for the lock held by FinalizeBlock and Commit")
	}
}

func TestRedialWaitsUpToAThirdOfThePeriod(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, period := range []time.Duration{time.Second, 30 * time.Second, time.Hour} {
		var top time.Duration
		seen := map[time.Duration]bool{}
		for range 2000 {
			d := jitter(period, r)
			if d < 0 || d > period/3 {
				t.Fatalf("period %v: delay %v outside 0..%v", period, d, period/3)
			}
			top = max(top, d)
			seen[d] = true
		}
		if len(seen) < 100 || top < period/4 {
			t.Fatalf("period %v: %d distinct delays, the largest %v", period, len(seen), top)
		}
	}
}

func TestAnchorsOfTheStateAreDialedAndAskedForPulses(t *testing.T) {
	self, other := testEndpoint(1, 26660), testEndpoint(2, 26660)
	v6 := op.Endpoint{Addr: op.Address{Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 3}, Size: 16}, Port: 443, P2PPort: 26656, NodeID: [20]byte{3}}
	l := buildAllowlist(nil, []op.Endpoint{other}, []op.Endpoint{self, other, v6})
	dial := dialTargets(l, self.NodeID)
	want := []string{hex.EncodeToString(other.NodeID[:]) + "@203.0.113.2:26661", hex.EncodeToString(v6.NodeID[:]) + "@[2001:db8::3]:26656"}
	if !slices.Equal(dial, want) {
		t.Fatalf("dials %q, want %q", dial, want)
	}
	pulse := pulseTargets([]string{"https://203.0.113.2:26660", "https://198.51.100.4:26660"}, l, self.NodeID)
	wantPulse := []string{"https://203.0.113.2:26660", "https://198.51.100.4:26660", "https://[2001:db8::3]:443"}
	if !slices.Equal(pulse, wantPulse) {
		t.Fatalf("pulse peers %q, want %q", pulse, wantPulse)
	}
	if got := pulseTargets([]string{"https://a.example:1"}, nil, self.NodeID); !slices.Equal(got, []string{"https://a.example:1"}) {
		t.Fatalf("pulse peers without a set: %q", got)
	}
}

func TestPulsePeersFollowTheSet(t *testing.T) {
	w := rules1Net(t, 1)
	b := addressed(t, "b", testEndpoint(2, 26660))
	n := &Node{App: w.app, cfg: NodeConfig{PulsePeers: []string{"https://198.51.100.4:26660"}}, resp: &responder{pulse: &pulser{}}}
	urls := func() []string {
		var out []string
		for _, p := range n.resp.pulse.peerList() {
			out = append(out, p.(*peerHTTP).url)
		}
		return out
	}
	n.syncPulsePeers()
	if got := urls(); !slices.Equal(got, []string{"https://198.51.100.4:26660"}) {
		t.Fatalf("before the addition: %q", got)
	}
	w.mustBlock(w.anchorSet(nil, []op.Anchor{b.op()}, 2, &b.freshness))
	n.syncPulsePeers()
	if got := urls(); !slices.Equal(got, []string{"https://198.51.100.4:26660", "https://203.0.113.2:26660"}) {
		t.Fatalf("after the addition: %q", got)
	}
	n.self = b.endpoint.NodeID
	n.pulseFrom = nil
	n.syncPulsePeers()
	if got := urls(); !slices.Equal(got, []string{"https://198.51.100.4:26660"}) {
		t.Fatalf("the anchor asks itself: %q", got)
	}
}

func TestPrevEndpointsRestoredFromTheSnapshot(t *testing.T) {
	w := rules1Net(t, 1)
	w.app.cfg.SnapshotOps = 1
	b, c := addressed(t, "b", testEndpoint(2, 26660)), addressed(t, "c", testEndpoint(3, 26660))
	w.mustBlock(w.anchorSet(nil, []op.Anchor{b.op()}, 2, &b.freshness))
	w.mustBlock(w.anchorSet(nil, []op.Anchor{c.op()}, 3, &c.freshness))
	if w.app.snaps.last != w.app.height {
		t.Fatalf("no snapshot at the head %d: %d", w.app.height, w.app.snaps.last)
	}
	if !slices.Equal(w.app.prevEnds, []op.Endpoint{b.endpoint}) {
		t.Fatalf("the previous set's endpoints %v", w.app.prevEnds)
	}
	r := &App{cfg: w.app.cfg, store: w.app.store, clock: w.app.clock}
	r.snaps.p = r.cfg.snapshotParams()
	if err := r.loadSnapshot(); err != nil || r.height != w.app.height {
		t.Fatalf("restart at %d: %v", r.height, err)
	}
	ids := func(set []fresh.Anchor) []op.KeyID {
		var out []op.KeyID
		for _, a := range set {
			out = append(out, a.ID)
		}
		return out
	}
	if !slices.Equal(r.prevVals, w.app.prevVals) || !slices.Equal(ids(r.prevSet), ids(w.app.prevSet)) || !slices.Equal(r.prevEnds, w.app.prevEnds) {
		t.Fatalf("restored previous set: validators %v, freshness %v, endpoints %v", r.prevVals, ids(r.prevSet), r.prevEnds)
	}
	r.chain = w.app.chain
	r.mark()
	for _, path := range []string{addrPath("203.0.113.2:1"), idPath(b.endpoint.NodeID), addrPath("203.0.113.3:1"), idPath(c.endpoint.NodeID)} {
		if !filterOK(r, path) {
			t.Errorf("after the restart %s is refused", path)
		}
	}
	if got := fmt.Sprint(dialTargets(r.allow.Load(), nodeID{})); !strings.Contains(got, "203.0.113.2:26661") || !strings.Contains(got, "203.0.113.3:26661") {
		t.Fatalf("dial targets after the restart: %s", got)
	}
}

func TestPeersAdmittedBeforeTheChainStarts(t *testing.T) {
	a := newApp(t, t.TempDir(), fold.Ed25519P256{})
	if a.chain != nil {
		t.Fatal("a new home has a chain")
	}
	peer := strings.Repeat("cd", 20)
	var err error
	if a.peers, err = parsePeers([]string{peer + "@192.0.2.7:26656"}); err != nil {
		t.Fatal(err)
	}
	a.mark()
	var id [20]byte
	hex.Decode(id[:], []byte(peer))
	if !filterOK(a, addrPath("192.0.2.7:1")) || !filterOK(a, idPath(id)) {
		t.Fatal("a node before InitChain refuses its configured peers")
	}
	if filterOK(a, addrPath("192.0.2.8:1")) {
		t.Fatal("a stranger admitted before InitChain")
	}
}
