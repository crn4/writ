package anchor

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/libs/log"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
)

func (w *testNet) anchorSetUntil(notAfter uint64, remove []op.ValidatorKey, add []op.Anchor, counter uint64, keys ...*sig.PrivateKey) []byte {
	w.t.Helper()
	rm, err := op.NewValidators(remove...)
	if err != nil {
		w.t.Fatal(err)
	}
	ad, err := op.NewAnchors(add...)
	if err != nil {
		w.t.Fatal(err)
	}
	o := op.Op{ChainID: []byte(w.chainName()), Counter: counter, NotAfter: notAfter, Kind: op.KindAnchorSet}
	o.Body.AnchorSet = op.AnchorSet{Remove: rm, Add: ad}
	return w.sign(&o, keys...)
}

func admitted(a *App, ep op.Endpoint) (bool, bool) {
	return filterOK(a, addrPath(ep.Addr.Netip().String()+":40000")), filterOK(a, idPath(ep.NodeID))
}

func TestIntroduceAdmitsUntilNotAfter(t *testing.T) {
	w := rules1Net(t, 1)
	a := w.app
	b := addressed(t, "b", testEndpoint(2, 26660))
	notAfter := w.time + 100
	tx := w.anchorSetUntil(notAfter, nil, []op.Anchor{b.op()}, 2, &b.freshness)
	if ip, id := admitted(a, b.endpoint); ip || id {
		t.Fatal("admitted before the introduction")
	}
	hash := a.hash
	var mu sync.Mutex
	if err := a.introduce(tx, &mu, 2); err != nil {
		t.Fatal(err)
	}
	if err := a.introduce(tx, &mu, 2); err != nil {
		t.Fatalf("the same introduction again: %v", err)
	}
	if l := a.intros.list.Load(); l == nil || len(*l) != 1 {
		t.Fatal("the same introduction kept twice")
	}
	if ip, id := admitted(a, b.endpoint); !ip || !id {
		t.Fatalf("introduced: address %v, node ID %v", ip, id)
	}
	if ip, _ := admitted(a, testEndpoint(9, 26660)); ip {
		t.Fatal("a stranger admitted with the introduction")
	}
	clock := a.clock
	a.clock = func() time.Time { return time.Unix(int64(notAfter), 0) }
	if ip, id := admitted(a, b.endpoint); !ip || !id {
		t.Fatal("not admitted at NotAfter")
	}
	a.clock = func() time.Time { return time.Unix(int64(notAfter)+1, 0) }
	if ip, id := admitted(a, b.endpoint); ip || id {
		t.Fatal("admitted after NotAfter")
	}
	a.clock = clock
	if a.hash != hash {
		t.Fatal("the introduction changed the head")
	}
	if res, err := a.CheckTx(ctx, &abci.RequestCheckTx{Tx: tx, Type: abci.CheckTxType_New}); err != nil || res.Code != 0 {
		t.Fatalf("the introduced operation is refused by the mempool: %v %v", res, err)
	}
	w.mustBlock(tx)
	if ip, id := admitted(a, b.endpoint); !ip || !id {
		t.Fatal("the added anchor is not admitted from the state")
	}
}

func TestIntroduceRefuses(t *testing.T) {
	w := rules1Net(t, 1)
	a := w.app
	b := addressed(t, "b", testEndpoint(2, 26660))
	other := key(t, "not the root")
	noAddr := op.Anchor{Validator: validatorOf(&b.validator), Freshness: pub(&b.freshness)}
	grant := w.grant(&other, 2)
	taken := b.op()
	taken.Validator = validatorOf(&w.anchors[0])
	unsignedByRoot := func() []byte {
		o := op.Op{ChainID: []byte(chainID), Counter: 2, NotAfter: w.time + 100, Kind: op.KindAnchorSet}
		ad, _ := op.NewAnchors(b.op())
		o.Body.AnchorSet = op.AnchorSet{Add: ad}
		o.Author = pub(&other).ID()
		return w.sign(&o, &other, &b.freshness)
	}
	for _, c := range []struct {
		name string
		tx   []byte
		err  error
	}{
		{"not an operation", []byte("junk"), ErrIntroduce},
		{"not an anchor set", grant, ErrIntroduce},
		{"a removal only", w.anchorSetUntil(w.time+100, []op.ValidatorKey{validatorOf(&w.anchors[0])}, nil, 2), ErrIntroduce},
		{"an anchor without an endpoint", w.anchorSetUntil(w.time+100, nil, []op.Anchor{noAddr}, 2, &b.freshness), ErrIntroduce},
		{"a validator already in the set", w.anchorSetUntil(w.time+100, nil, []op.Anchor{taken}, 2, &b.freshness), nil},
		{"not signed by the root", unsignedByRoot(), nil},
		{"past its NotAfter", w.anchorSetUntil(w.time-1, nil, []op.Anchor{b.op()}, 2, &b.freshness), nil},
		{"a used counter", w.anchorSetUntil(w.time+100, nil, []op.Anchor{b.op()}, 1, &b.freshness), nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			err := a.introduce(c.tx, &mu, 4)
			if err == nil || c.err != nil && !errors.Is(err, c.err) {
				t.Fatalf("got %v, want %v", err, c.err)
			}
			if ip, id := admitted(a, b.endpoint); ip || id {
				t.Fatal("admitted")
			}
		})
	}
}

func TestIntroductionsBounded(t *testing.T) {
	w := rules1Net(t, 1)
	a := w.app
	var mu sync.Mutex
	var eps []op.Endpoint
	for i, until := range []uint64{w.time + 50, w.time + 100, w.time + 100} {
		n := addressed(t, string(rune('b'+i)), testEndpoint(byte(2+i), 26660))
		eps = append(eps, n.endpoint)
		err := a.introduce(w.anchorSetUntil(until, nil, []op.Anchor{n.op()}, 2, &n.freshness), &mu, 2)
		if i < 2 && err != nil || i == 2 && !errors.Is(err, ErrIntroductions) {
			t.Fatalf("introduction %d: %v", i, err)
		}
	}
	if ip, _ := admitted(a, eps[2]); ip {
		t.Fatal("an introduction over the limit admitted")
	}
	clock := a.clock
	a.clock = func() time.Time { return time.Unix(int64(w.time+51), 0) }
	n := addressed(t, "d", testEndpoint(4, 26660))
	err := a.introduce(w.anchorSetUntil(w.time+100, nil, []op.Anchor{n.op()}, 2, &n.freshness), &mu, 2)
	a.clock = clock
	if err != nil {
		t.Fatalf("an introduction after one expired: %v", err)
	}
	if ip, _ := admitted(a, eps[0]); ip {
		t.Fatal("the expired introduction admitted")
	}
	if ip, _ := admitted(a, eps[2]); !ip {
		t.Fatal("the introduction after the expiry not admitted")
	}
}

func TestIntroduceHoldsTheAppLock(t *testing.T) {
	w := rules1Net(t, 1)
	b := addressed(t, "b", testEndpoint(2, 26660))
	tx := w.anchorSetUntil(w.time+100, nil, []op.Anchor{b.op()}, 2, &b.freshness)
	var mu sync.Mutex
	mu.Lock()
	done := make(chan error, 1)
	go func() { done <- w.app.introduce(tx, &mu, 2) }()
	select {
	case <-done:
		t.Fatal("the introduction ran without the lock FinalizeBlock and Commit hold")
	case <-time.After(200 * time.Millisecond):
	}
	mu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestIntroduceAnswersByOutcome(t *testing.T) {
	w := rules1Net(t, 1)
	b := addressed(t, "b", testEndpoint(2, 26660))
	tx := w.anchorSetUntil(w.time+100, nil, []op.Anchor{b.op()}, 2, &b.freshness)
	n := &Node{App: w.app, cfg: NodeConfig{MaxIntroductions: 1}, abci: &sync.Mutex{}, heavy: limit.NewRequests(4, 4, time.Second), calls: limit.NewRequests(4, 4, time.Second), boxes: &mailboxes{}, rpc: http.NotFoundHandler()}
	c := addressed(t, "c", testEndpoint(3, 26660))
	for _, s := range []struct {
		name  string
		body  []byte
		limit int
		code  int
	}{
		{"junk", []byte("junk"), 1 << 20, http.StatusBadRequest},
		{"over the body limit", tx, len(tx) - 1, http.StatusBadRequest},
		{"refused by the state", w.anchorSetUntil(w.time+100, nil, []op.Anchor{b.op()}, 1, &b.freshness), 1 << 20, http.StatusForbidden},
		{"introduced", tx, len(tx), http.StatusOK},
		{"over the limit", w.anchorSetUntil(w.time+100, nil, []op.Anchor{c.op()}, 2, &c.freshness), 1 << 20, http.StatusTooManyRequests},
	} {
		n.cfg.MaxRPCBody = int64(s.limit)
		rec := httptest.NewRecorder()
		n.handler().ServeHTTP(deadlines{rec}, httptest.NewRequest(http.MethodPost, "/introduce", bytes.NewReader(s.body)))
		if rec.Code != s.code {
			t.Fatalf("%s: %d %s, want %d", s.name, rec.Code, rec.Body, s.code)
		}
	}
}

type faultyVerifier struct{ fail atomic.Bool }

func (v *faultyVerifier) Verify(alg sig.Alg, key, msg []byte, s *sig.Signature) bool {
	if v.fail.Load() {
		panic("signature verification failed hard")
	}
	return fold.Ed25519P256{}.Verify(alg, key, msg, s)
}

func TestIntroductionPanicReleasesTheLockAndKeepsTheState(t *testing.T) {
	v := &faultyVerifier{}
	w := &testNet{t: t, root: key(t, "root"), time: start}
	w.g = genesis.Genesis{ChainID: chainID, Time: start, Params: params.Default(), Threshold: 1, RootKeys: []genesis.Key{genesis.KeyOf(pub(&w.root))}}
	vk, fk := key(t, "validator 0"), key(t, "freshness 0")
	w.anchors = append(w.anchors, vk)
	w.g.Anchors = append(w.g.Anchors, genesis.Anchor{Validator: fmt.Sprintf("%x", validatorOf(&vk)), Freshness: genesis.KeyOf(pub(&fk))})
	w.dir = t.TempDir()
	w.app = newApp(t, w.dir, v)
	if _, err := w.app.InitChain(ctx, w.initRequest()); err != nil {
		t.Fatal(err)
	}
	w.toRules(1)
	a := w.app
	b := addressed(t, "b", testEndpoint(2, 26660))
	tx := w.anchorSetUntil(w.time+100, nil, []op.Anchor{b.op()}, 2, &b.freshness)
	mark, anchors := a.s.Mark(), slices.Clone(a.s.Control().Anchors)
	var mu sync.Mutex
	v.fail.Store(true)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the verifier's panic did not reach the caller")
			}
		}()
		a.introduce(tx, &mu, 4)
	}()
	v.fail.Store(false)
	if a.s.Mark() != mark || !slices.Equal(a.s.Control().Anchors, anchors) {
		t.Fatal("a panic inside the check left the committed state changed")
	}
	if !mu.TryLock() {
		t.Fatal("a panic inside the check left the application lock held")
	}
	mu.Unlock()
	if ip, id := admitted(a, b.endpoint); ip || id {
		t.Fatal("admitted after a failed check")
	}
	if err := a.introduce(tx, &mu, 4); err != nil {
		t.Fatal(err)
	}
	w.mustBlock(tx)
}

func TestIntroductionRightAfterABlockThatChangedTheSet(t *testing.T) {
	w := rules1Net(t, 1)
	b, c := addressed(t, "b", testEndpoint(2, 26660)), addressed(t, "c", testEndpoint(3, 26660))
	w.mustBlock(w.anchorSet(nil, []op.Anchor{b.op()}, 2, &b.freshness))
	tx := w.anchorSetUntil(w.time+100, nil, []op.Anchor{c.op()}, 3, &c.freshness)
	var mu sync.Mutex
	if err := w.app.introduce(tx, &mu, 4); err != nil {
		t.Fatalf("an introduction in the pause after a block that added an anchor: %v", err)
	}
	if ip, id := admitted(w.app, c.endpoint); !ip || !id {
		t.Fatal("not admitted")
	}
	w.mustBlock(tx)
}

func TestIntroducedAnchorDialedAtOnce(t *testing.T) {
	w := rules1Net(t, 1)
	a := w.app
	b := addressed(t, "b", testEndpoint(2, 26660))
	notAfter := w.time + 100
	tx := w.anchorSetUntil(notAfter, nil, []op.Anchor{b.op()}, 2, &b.freshness)
	bID := fmt.Sprintf("%x", b.endpoint.NodeID)
	var mu sync.Mutex
	n := &Node{App: a, cfg: NodeConfig{RedialSeconds: 3600, MaxRPCBody: 1 << 20, MaxIntroductions: 2}, stop: make(chan struct{}), kick: make(chan struct{}, 1), log: log.NewNopLogger(), abci: &mu}
	f := &fakeDialer{have: map[string]bool{}, done: make(chan struct{}, 8)}
	go n.redialLoop(f)
	defer close(n.stop)
	for _, c := range []struct {
		name   string
		body   []byte
		status int
		dial   bool
	}{
		{"the introduction", tx, http.StatusOK, true},
	} {
		rec := httptest.NewRecorder()
		n.serveIntroduce(rec, httptest.NewRequest(http.MethodPost, "/introduce", bytes.NewReader(c.body)))
		if rec.Code != c.status {
			t.Fatalf("%s: status %d, want %d", c.name, rec.Code, c.status)
		}
		select {
		case <-f.done:
			if !c.dial {
				t.Fatalf("%s: dialed", c.name)
			}
		case <-time.After(time.Second):
			if c.dial {
				t.Fatalf("%s: the introduced anchor not dialed within a second", c.name)
			}
		}
	}
	f.mu.Lock()
	dialed := slices.Clone(f.dialed)
	f.mu.Unlock()
	if !slices.Equal(dialed, []string{bID}) {
		t.Fatalf("dialed %q, want %q", dialed, bID)
	}
	for _, c := range []struct {
		at   uint64
		want []string
	}{
		{notAfter, []string{bID + "@" + netip.AddrPortFrom(b.endpoint.Addr.Netip(), b.endpoint.P2PPort).String()}},
		{notAfter + 1, nil},
	} {
		got := dialTargets(a.intros.ends(time.Unix(int64(c.at), 0)), nodeID{})
		if !slices.Equal(got, c.want) {
			t.Fatalf("dial targets at %d: %q, want %q", c.at, got, c.want)
		}
	}
	if got := dialTargets(a.intros.ends(time.Unix(int64(notAfter), 0)), b.endpoint.NodeID); len(got) != 0 {
		t.Fatalf("an anchor dials itself: %q", got)
	}
}

func TestIntroducedAnchorRedialedEveryRound(t *testing.T) {
	w := rules1Net(t, 1)
	a := w.app
	b := addressed(t, "b", testEndpoint(2, 26660))
	tx := w.anchorSetUntil(w.time+100, nil, []op.Anchor{b.op()}, 2, &b.freshness)
	var mu sync.Mutex
	if err := a.introduce(tx, &mu, 2); err != nil {
		t.Fatal(err)
	}
	n := &Node{App: a, cfg: NodeConfig{RedialSeconds: 1}, stop: make(chan struct{}), kick: make(chan struct{}, 1), log: log.NewNopLogger(), abci: &mu}
	f := &fakeDialer{have: map[string]bool{}, done: make(chan struct{}, 8)}
	go n.redialLoop(f)
	defer close(n.stop)
	for i := range 2 {
		select {
		case <-f.done:
		case <-time.After(3 * time.Second):
			t.Fatalf("round %d did not dial the introduced anchor", i+1)
		}
	}
}

func TestIntroduceKicksOnlyWhenAdmitted(t *testing.T) {
	w := rules1Net(t, 1)
	a := w.app
	b := addressed(t, "b", testEndpoint(2, 26660))
	c := addressed(t, "c", testEndpoint(3, 26660))
	tx := w.anchorSetUntil(w.time+100, nil, []op.Anchor{b.op()}, 2, &b.freshness)
	refused := w.anchorSetUntil(w.time+100, nil, []op.Anchor{c.op()}, 7, &c.freshness)
	var mu sync.Mutex
	n := &Node{App: a, cfg: NodeConfig{MaxRPCBody: 1 << 20, MaxIntroductions: 2}, kick: make(chan struct{}, 1), abci: &mu}
	for _, s := range []struct {
		name  string
		body  []byte
		kicks int
	}{
		{"not an operation", []byte("junk"), 0},
		{"refused by the state", refused, 0},
		{"admitted", tx, 1},
		{"not an operation after an admission", []byte("junk"), 0},
	} {
		n.serveIntroduce(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/introduce", bytes.NewReader(s.body)))
		if len(n.kick) != s.kicks {
			t.Fatalf("%s: %d kicks pending, want %d", s.name, len(n.kick), s.kicks)
		}
		for len(n.kick) > 0 {
			<-n.kick
		}
	}
}

func TestIntroducedEndsOncePerEndpoint(t *testing.T) {
	w := rules1Net(t, 1)
	a := w.app
	b := addressed(t, "b", testEndpoint(2, 26660))
	var mu sync.Mutex
	for _, later := range []uint64{100, 101} {
		tx := w.anchorSetUntil(w.time+later, nil, []op.Anchor{b.op()}, 2, &b.freshness)
		if err := a.introduce(tx, &mu, 2); err != nil {
			t.Fatal(err)
		}
	}
	if l := a.intros.list.Load(); l == nil || len(*l) != 2 {
		t.Fatal("two introductions of one anchor not both held")
	}
	if got := a.intros.ends(time.Unix(int64(w.time), 0)); got == nil || len(got.ends) != 1 {
		t.Fatalf("ends %+v, want the one endpoint", got)
	}
}

func TestAnchorManagementPassesFullDownloads(t *testing.T) {
	w := rules1Net(t, 1)
	heavy := limit.NewRequests(2, 1, time.Second)
	for _, src := range []string{"198.51.100.1", "198.51.100.2"} {
		if !heavy.Take(netip.MustParseAddr(src)) {
			t.Fatal("the download pool did not take a source")
		}
	}
	b := addressed(t, "b", testEndpoint(2, 26660))
	resp, err := newResponder(chainID, b.freshness)
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{App: w.app, resp: resp, me: b.own(), cfg: NodeConfig{MaxIntroductions: 1, MaxRPCBody: 1 << 20}, abci: &sync.Mutex{}, heavy: heavy, calls: limit.NewRequests(4, 4, time.Second), boxes: &mailboxes{}, rpc: http.NotFoundHandler()}
	for _, c := range []struct {
		path string
		code int
		body string
	}{
		{"/blocks", http.StatusTooManyRequests, "busy"},
		{"/snapshot", http.StatusTooManyRequests, "busy"},
		{"/introduce", http.StatusBadRequest, ErrIntroduce.Error()},
		{"/anchor-set", http.StatusBadRequest, ErrCosignDraft.Error()},
	} {
		rec := httptest.NewRecorder()
		n.handler().ServeHTTP(deadlines{rec}, httptest.NewRequest(http.MethodPost, c.path, bytes.NewReader([]byte("junk"))))
		if rec.Code != c.code || !strings.HasPrefix(rec.Body.String(), c.body) {
			t.Fatalf("%s with the download pool full: %d %s, want %d %s", c.path, rec.Code, rec.Body, c.code, c.body)
		}
	}
}
