package fold

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func (n *net) take() [][]byte {
	txs := n.held
	n.held, n.hold = nil, false
	return txs
}

func noErrors(t *testing.T, errs []error) {
	t.Helper()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("operation %d: %v", i, err)
		}
	}
}

func TestBlockAppliesRevokesFirst(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.enroll("A", "a", "n2", "t1", "t1"))
	c := NewChain(n.s, n.f.verify, n.now)
	n.hold = true
	n.okErr(n.adopt("B", "b", nil, []string{"n2", "n2#t1"}))
	n.okErr(n.revokeEra("A", "", "a"))
	txs := n.take()
	errs := make([]error, len(txs))
	if _, err := c.Finalize(txs, n.now, errs); err != nil {
		t.Fatal(err)
	}
	noErrors(t, errs)
	if !n.inForce("n2") || !c.Table().InForce(n.fid("n2")) {
		t.Fatal("the adopted node must stay in force")
	}
}

func TestBlockTimeGoesForward(t *testing.T) {
	n := newNet(t)
	c := NewChain(n.s, n.f.verify, n.now)
	n.hold = true
	n.admin("A", "a", "t1", 2, 6)
	txs := n.take()
	before := n.s.Commit()
	if _, err := c.Finalize(txs, n.now-1, make([]error, 1)); err != ErrTime {
		t.Fatalf("got %v, want %v", err, ErrTime)
	}
	if n.s.Commit() != before {
		t.Fatal("a block from the past changed the state")
	}
}

func TestCheckerKeepsThePool(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 4, 6)
	c := NewChain(n.s, n.f.verify, n.now)
	n.hold = true
	n.okErr(n.enroll("A", "a", "n1", "t1"))
	n.okErr(n.enroll("A", "a", "n2", "t1"))
	n.okErr(n.enroll("A", "a", "n3", "t1"))
	txs := n.take()
	for i, tx := range txs[:2] {
		if err := c.Check(tx); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	if err := c.Check(txs[1]); err != ErrCounter {
		t.Fatalf("repeat: got %v, want %v", err, ErrCounter)
	}
	before := c.check.f.s.Mark()
	errs := make([]error, 2)
	if err := c.Propose(txs[:2], n.now, errs); err != nil {
		t.Fatal(err)
	}
	noErrors(t, errs)
	if c.check.f.s.Mark() != before {
		t.Fatal("the proposal left a trace in the check state")
	}
	if err := c.Check(txs[2]); err != nil {
		t.Fatalf("the pool was lost: %v", err)
	}
	if _, err := c.Finalize(txs[:2], n.now, errs); err != nil {
		t.Fatal(err)
	}
	noErrors(t, errs)
	if err := c.Check(txs[0]); err != ErrCounter {
		t.Fatalf("committed: got %v, want %v", err, ErrCounter)
	}
	if err := c.Check(txs[2]); err != ErrCounter {
		t.Fatalf("the pending operation was lost with the block: %v", err)
	}
	c.ResetPool()
	if err := c.Check(txs[2]); err != nil {
		t.Fatalf("recheck after the block: %v", err)
	}
}

func TestRollbackRejectsForeignMarks(t *testing.T) {
	for name, stale := range map[string]func(n *net) state.Mark{
		"released": func(n *net) state.Mark {
			m := n.s.Mark()
			n.s.Commit()
			return m
		},
		"ahead": func(n *net) state.Mark {
			m := n.s.Mark()
			n.okErr(n.enroll("A", "a", "n1", "t1"))
			ahead := n.s.Mark()
			n.s.Rollback(m)
			return ahead
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newNet(t)
			n.admin("A", "a", "t1", 2, 6)
			n.s.Commit()
			m := stale(n)
			defer func() {
				if recover() == nil {
					t.Fatal("rollback to a foreign mark must panic")
				}
			}()
			n.s.Rollback(m)
		})
	}
}

type countingVerifier struct {
	calls int
}

func (c *countingVerifier) Verify(alg sig.Alg, key []byte, msg []byte, s *sig.Signature) bool {
	c.calls++
	return Ed25519P256{}.Verify(alg, key, msg, s)
}

func TestSigCache(t *testing.T) {
	if _, err := NewSigCache(acceptAll{}, MaxCacheLog+1); err != ErrCacheSize {
		t.Fatalf("got %v, want %v", err, ErrCacheSize)
	}
	n := newNet(t)
	key := n.pub("k")
	msg, other := []byte("message"), []byte("messagf")
	good := n.signature("k", msg)
	bad := *good
	bad[0] ^= 1
	for _, log := range []uint8{0, 4} {
		inner := &countingVerifier{}
		c := must(NewSigCache(inner, log))
		for _, step := range []struct {
			msg   []byte
			s     *sig.Signature
			ok    bool
			calls int
		}{
			{msg, good, true, 1},
			{msg, good, true, 1},
			{msg, &bad, false, 2},
			{msg, &bad, false, 3},
			{other, good, false, 4},
			{msg, good, true, 4},
		} {
			if got := c.Verify(key.Alg, key.Bytes, step.msg, step.s); got != step.ok || inner.calls != step.calls {
				t.Fatalf("log %d: got %v after %d calls, want %v after %d", log, got, inner.calls, step.ok, step.calls)
			}
		}
		other := n.pub("other")
		if c.Verify(other.Alg, other.Bytes, msg, good) {
			t.Fatal("a signature passed under another key")
		}
	}
}

func FuzzBlocks(f *testing.F) {
	for r := range 32 {
		seed := make([]byte, 1+6*fuzzSteps)
		seed[0] = byte(r)
		rng := rand.NewPCG(uint64(r), 2)
		for i := 1; i < len(seed); i++ {
			seed[i] = byte(rng.Uint64() >> 56)
		}
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		d := fuzzDiff(t, data)
		d.n.record = true
		d.fuzzPrelude(data[0])
		for range fuzzSteps {
			d.step()
		}
		runBlocks(t, d.n.sent, fuzzAnchorsOf(data[0]), rand.New(rand.NewPCG(uint64(data[0]), 3)))
	})
}

func runBlocks(t *testing.T, sent []sentOp, anchors int, rng *rand.Rand) {
	cache := must(NewSigCache(Ed25519P256{}, 10))
	ref, main, perm := newNetAnchors(t, anchors), newNetAnchors(t, anchors), newNetAnchors(t, anchors)
	ref.f.verify, perm.f.verify = cache, cache
	chain := NewChain(main.s, cache, start)
	replay := NewChain(newNetAnchors(t, anchors).s, must(NewSigCache(Ed25519P256{}, 10)), start)
	sparseNet := newNetAnchors(t, anchors)
	sparse := NewReplica(sparseNet.s, must(NewSigCache(Ed25519P256{}, 10)), start)
	lim := ref.s.Control().Params.Limits
	var e op.Envelope
	last, idle := uint64(start), false
	quiet := func(at uint64) {
		h, err := chain.Finalize(nil, at, nil)
		if err != nil {
			t.Fatal(err)
		}
		if idle || rng.IntN(2) == 0 {
			return
		}
		if hs, err := sparse.Tick(at); err != nil || hs != h {
			t.Fatalf("a tick changed the AppHash: %v", err)
		}
		if k, ok := sameFlows(tableFlows(sparse.Table(), sparseNet.s), tableFlows(chain.Table(), main.s)); !ok {
			t.Fatalf("after a tick at %d the sparse table differs in %v", at, k)
		}
	}
	for len(sent) > 0 {
		now, size := sent[0].now, 1
		idle = rng.IntN(4) == 0
		for at := last + 1 + uint64(rng.IntN(7200)); at < now; at += 1 + uint64(rng.IntN(7200)) {
			quiet(at)
		}
		for size < len(sent) && sent[size].now == now && rng.IntN(6) != 0 {
			size++
		}
		txs := make([][]byte, size)
		for i := range txs {
			txs[i] = sent[i].enc
		}
		sent = sent[size:]
		want := make([]error, size)
		ref.f.startBlock()
		for _, revoke := range []bool{true, false} {
			for i, tx := range txs {
				if must(0, e.Decode(tx, &lim)); e.Op.Kind.IsRevoke() == revoke {
					want[i] = ref.f.Apply(&e, now)
				}
			}
		}
		head := chain.head
		for i, tx := range txs {
			mark := chain.f.s.Mark()
			tried := chain.Try(tx, now)
			if chain.f.s.Mark() != mark || chain.f.s.Commit() != head {
				t.Fatalf("trying operation %d left a trace in the committed state", i)
			}
			if size == 1 && tried != want[i] {
				t.Fatalf("trying the only operation of a block: %v, the block: %v", tried, want[i])
			}
		}
		for _, tx := range txs {
			_ = chain.Check(tx)
		}
		before := chain.check.f.s.Mark()
		got := make([]error, size)
		if err := chain.Propose(txs, now, got); err != nil {
			t.Fatal(err)
		}
		sameErrors(t, "proposal", got, want)
		if chain.check.f.s.Mark() != before {
			t.Fatal("the proposal left a trace in the check state")
		}
		h, err := chain.Finalize(txs, now, got)
		if err != nil {
			t.Fatal(err)
		}
		sameErrors(t, "block", got, want)
		replayed := make([]error, size)
		if hr, err := replay.Replay(txs, now, replayed); err != nil || hr != h {
			t.Fatalf("replay with batched signatures differs: %v", err)
		}
		sameErrors(t, "replay", replayed, want)
		if h != ref.s.Commit() {
			t.Fatal("the block differs from the operations applied one by one")
		}
		if hs, err := sparse.Replay(txs, now, make([]error, size)); err != nil || hs != h {
			t.Fatalf("the sparse replay differs after a block: %v", err)
		}
		if k, ok := sameFlows(tableFlows(sparse.Table(), sparseNet.s), tableFlows(chain.Table(), main.s)); !ok {
			t.Fatalf("after a block the sparse table differs in %v", k)
		}
		last = now
		order := shuffleRevokes(txs, rng, &e, &lim)
		shuffled := make([][]byte, size)
		for i, j := range order {
			shuffled[i] = txs[j]
		}
		if err := perm.f.Block(shuffled, now, got); err != nil {
			t.Fatal(err)
		}
		for i, j := range order {
			if !errors.Is(got[i], want[j]) {
				t.Fatalf("moved revokes: operation %d: got %v, want %v", j, got[i], want[j])
			}
		}
		if perm.s.Commit() != h {
			t.Fatal("moving revokes inside the block changed the AppHash")
		}
		if k, ok := sameFlows(tableFlows(chain.Table(), main.s), tableFlowsAt(ref.s, now)); !ok {
			t.Fatalf("published table: %v differs", k)
		}
	}
	idle = false
	for _, gap := range []uint64{3600, 86400, 40 * 86400, 400 * 86400} {
		last += gap
		quiet(last)
	}
	if hs, err := sparse.Tick(last); err != nil || hs != chain.head {
		t.Fatalf("a final tick changed the AppHash: %v", err)
	}
	if k, ok := sameFlows(tableFlows(sparse.Table(), sparseNet.s), tableFlows(chain.Table(), main.s)); !ok {
		t.Fatalf("after the last tick the sparse table differs in %v", k)
	}
	if err := main.s.CheckDerived(main.f.last); err != nil {
		t.Fatalf("derived state: %v", err)
	}
	if err := sparseNet.s.CheckDerived(sparse.f.last); err != nil {
		t.Fatalf("sparse derived state: %v", err)
	}
}

func sameErrors(t *testing.T, what string, got, want []error) {
	t.Helper()
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%s: operation %d: got %v, want %v", what, i, got[i], want[i])
		}
	}
}

func shuffleRevokes(txs [][]byte, rng *rand.Rand, e *op.Envelope, lim *op.Limits) []int {
	var revokes, rest []int
	for i, tx := range txs {
		if must(0, e.Decode(tx, lim)); e.Op.Kind.IsRevoke() {
			revokes = append(revokes, i)
		} else {
			rest = append(rest, i)
		}
	}
	at := 0
	for _, r := range revokes {
		at += rng.IntN(len(rest) + 1 - at)
		rest = slices.Insert(rest, at, r)
		at++
	}
	return rest
}

func TestBlockRejectsUndecodable(t *testing.T) {
	n := newNet(t)
	c := NewChain(n.s, n.f.verify, n.now)
	n.hold = true
	n.admin("A", "a", "t1", 2, 6)
	n.okErr(n.revokeEra("root", "", "a"))
	held := n.take()
	valid, revoke := held[0], held[1]
	garbage := []byte{0x83, 0x01}
	if err := c.Check(garbage); err == nil {
		t.Fatal("check accepted garbage")
	}
	txs := [][]byte{garbage, valid, valid[:len(valid)-1], revoke[:len(revoke)-1]}
	errs := make([]error, len(txs))
	if _, err := c.Finalize(txs, n.now, errs); err != nil {
		t.Fatal(err)
	}
	var e op.Envelope
	lim := n.s.Control().Params.Limits
	for i, tx := range txs {
		if want := e.Decode(tx, &lim); i != 1 && (want == nil || errs[i] != want) {
			t.Fatalf("operation %d: got %v, want the decode error %v", i, errs[i], want)
		}
	}
	if errs[1] != nil || n.s.KeyCount() != 3 {
		t.Fatalf("the valid operation must apply alone: %v, %d keys", errs[1], n.s.KeyCount())
	}
}

func TestProposalAtALaterTime(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 4, 6)
	c := NewChain(n.s, n.f.verify, n.now)
	n.hold = true
	n.okErr(n.enroll("A", "a", "n1", "t1"))
	txs := n.take()
	errs := make([]error, 1)
	if err := c.Propose(txs, n.now+100, errs); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Finalize(txs, n.now+10, errs); err != nil {
		t.Fatal(err)
	}
	noErrors(t, errs)
}

type failOnce struct {
	v     Verifier
	calls int
	fail  int
}

func (f *failOnce) Verify(alg sig.Alg, key []byte, msg []byte, s *sig.Signature) bool {
	f.calls++
	return f.calls != f.fail && f.v.Verify(alg, key, msg, s)
}

func TestDivergedCheckStateStops(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 4, 6)
	v := &failOnce{v: Ed25519P256{}}
	c := NewChain(n.s, v, n.now)
	n.hold = true
	n.okErr(n.enroll("A", "a", "n1", "t1"))
	txs := n.take()
	v.fail = v.calls + 3
	defer func() {
		if r := recover(); r != "fold: the check state diverged from the committed state" {
			t.Fatalf("a diverged check state must stop the node, got %v", r)
		}
	}()
	c.Finalize(txs, n.now, make([]error, 1))
}

func TestTableFollowsDeadlines(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 4, 2)
	n.okErr(n.enroll("A", "a", "web", "t1", "t1"))
	n.okErr(n.grant("A", "a", "U", "u", enrT1(), 1, n.now+3600))
	n.okErr(n.enroll("U", "u", "runner", "t1", "t1"))
	c := NewChain(n.s, n.f.verify, n.now)
	web, runner := n.fid("web"), n.fid("runner")
	gen := c.Table().Generation()
	step := func(dt uint64, wantWeb, wantRunner, rebuilt bool) {
		t.Helper()
		n.now += dt
		if _, err := c.Finalize(nil, n.now, nil); err != nil {
			t.Fatal(err)
		}
		tb := c.Table()
		if tb.Time() != n.now || tb.InForce(web) != wantWeb || tb.InForce(runner) != wantRunner {
			t.Fatalf("at +%d: web %v runner %v, time %d", n.now-start, tb.InForce(web), tb.InForce(runner), tb.Time())
		}
		if k, ok := sameFlows(tableFlows(tb, n.s), tableFlowsAt(n.s, n.now)); !ok {
			t.Fatalf("reused table differs: %v", k)
		}
		if (tb.Generation() != gen) != rebuilt {
			t.Fatalf("at +%d: generation %d after %d, rebuilt %v", n.now-start, tb.Generation(), gen, rebuilt)
		}
		gen = tb.Generation()
	}
	step(10, true, true, false)
	step(3600, true, false, true)
	step(day, true, false, false)
	step(day, false, false, true)
}

func replayPair(t *testing.T) (*net, *Chain, *Chain) {
	n := newNet(t)
	a := NewChain(n.s.Rebuilt(), must(NewSigCache(Ed25519P256{}, 10)), n.now)
	b := NewChain(n.s.Rebuilt(), must(NewSigCache(Ed25519P256{}, 10)), n.now)
	return n, a, b
}

func sameBlock(t *testing.T, a, b *Chain, txs [][]byte, now uint64) []error {
	t.Helper()
	ea, eb := make([]error, len(txs)), make([]error, len(txs))
	ha, err := a.Finalize(txs, now, ea)
	if err != nil {
		t.Fatal(err)
	}
	hb, err := b.Replay(txs, now, eb)
	if err != nil {
		t.Fatal(err)
	}
	sameErrors(t, "replay", eb, ea)
	if ha != hb {
		t.Fatal("replay and finalize reach different states")
	}
	return ea
}

func TestReplayMatchesFinalize(t *testing.T) {
	n, a, b := replayPair(t)
	n.hold = true
	n.admin("A", "a", "t1", 8, 6)
	n.admin("B", "b", "t1", 8, 6)
	sameBlock(t, a, b, n.take(), n.now)
	n.hold = true
	for i := range 4 {
		n.okErr(n.enroll("A", "a", fmt.Sprint("n", i), "t1"))
	}
	txs := n.take()
	bad := append([]byte(nil), txs[2]...)
	bad[len(bad)-1] ^= 1
	txs[2] = bad
	errs := sameBlock(t, a, b, txs, n.now)
	if errs[0] != nil || errs[1] != nil || errs[2] != ErrSignature || errs[3] != ErrCounter {
		t.Fatalf("errors %v", errs)
	}
}

func TestReplayRefusesSmallOrderKey(t *testing.T) {
	n, a, b := replayPair(t)
	identity := op.PubKey{Alg: sig.Ed25519, Bytes: append([]byte{1}, make([]byte, 31)...)}
	o := op.Op{ChainID: testChain, Counter: 1, NotAfter: n.now + day, Kind: op.KindGrant}
	o.Body.Grant = op.Grant{Subject: identity, Label: []byte("ghost"), Caps: caps("t1", adminActs...), NodeLimit: 1, DeviceLimit: 1,
		FactLimit: 10, Term: term(6)}
	msg := op.AppendSigned(nil, &o)
	var forged sig.Signature
	forged[0] = 1
	enc := op.AppendEnvelope(nil, &o, []op.RootSig{{Index: 0, Sig: n.signature("root", msg)}}, []*sig.Signature{&forged})
	if errs := sameBlock(t, a, b, [][]byte{enc}, n.now); errs[0] != ErrSignature {
		t.Fatalf("a signature under a small-order key: %v", errs[0])
	}
}

type rejectAll struct{}

func (rejectAll) Verify(sig.Alg, []byte, []byte, *sig.Signature) bool { return false }

func TestReplayKeepsTheInnerVerifier(t *testing.T) {
	n := newNet(t)
	c := NewChain(n.s.Rebuilt(), must(NewSigCache(rejectAll{}, 10)), n.now)
	n.hold = true
	n.admin("A", "a", "t1", 8, 6)
	errs := make([]error, 1)
	if _, err := c.Replay(n.take(), n.now, errs); err != nil || errs[0] != ErrSignature {
		t.Fatalf("the batch bypassed the cache's verifier: %v %v", err, errs[0])
	}
}

func TestReplayPrimesTheCache(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 8, 6)
	cache := must(NewSigCache(Ed25519P256{}, 12))
	c := NewChain(n.s.Rebuilt(), cache, n.now)
	n.hold = true
	for i := range 4 {
		n.okErr(n.enroll("A", "a", fmt.Sprint("p", i), "t1"))
	}
	txs := n.take()
	used := func() int {
		k := 0
		for _, s := range cache.slots {
			if s.used {
				k++
			}
		}
		return k
	}
	c.f.prime(txs)
	if got := used(); got != 8 {
		t.Fatalf("%d signatures cached by the batch, want 8", got)
	}
}

func sameTable(t *testing.T, what string, got, want *access.Table, gs, ws *state.State) {
	t.Helper()
	if got.Time() != want.Time() || got.ValidUntil() != want.ValidUntil() {
		t.Fatalf("%s: time %d until %d, want %d until %d", what, got.Time(), got.ValidUntil(), want.Time(), want.ValidUntil())
	}
	for i := range ws.FactCount() {
		if f := state.FID(i); got.InForce(f) != want.InForce(f) {
			t.Fatalf("%s: fact %d in force %v", what, i, got.InForce(f))
		}
	}
	if k, ok := sameFlows(tableFlows(got, gs), tableFlows(want, ws)); !ok {
		t.Fatalf("%s: %v differs", what, k)
	}
}

func TestReplayTableFollowsEachBlock(t *testing.T) {
	n := newNet(t)
	lazy := NewReplica(n.s.Rebuilt(), must(NewSigCache(Ed25519P256{}, 10)), n.now)
	eager := NewChain(n.s.Rebuilt(), must(NewSigCache(Ed25519P256{}, 10)), n.now)
	blocks := []struct {
		gap  uint64
		ops  func()
		read bool
	}{
		{60, func() { n.admin("A", "a", "t1", 8, 6) }, true},
		{60, func() { n.okErr(n.enroll("A", "a", "n1", "t1", "t1")); n.okErr(n.enroll("A", "a", "n2", "t1", "t1")) }, false},
		{60, func() { n.okErr(n.assertAllow("A", "a", "t1", "t1")) }, true},
		{60, func() {}, true},
		{60, func() { n.okErr(n.retract("A", "a", "allow:A")) }, false},
		{60, func() { n.okErr(n.assertAllow("A", "a", "t1", "t1")) }, true},
		{7 * day, func() {}, true},
		{60, func() {}, true},
	}
	flows := 0
	for i, b := range blocks {
		n.now += b.gap
		n.hold = true
		b.ops()
		txs := n.take()
		ee, el := make([]error, len(txs)), make([]error, len(txs))
		he, err := eager.Finalize(txs, n.now, ee)
		if err != nil {
			t.Fatal(err)
		}
		hl, err := lazy.Replay(txs, n.now, el)
		if err != nil || hl != he {
			t.Fatalf("block %d: replay differs: %v", i, err)
		}
		noErrors(t, el)
		if b.read {
			sameTable(t, fmt.Sprint("block ", i), lazy.Table(), eager.Table(), lazy.f.s, eager.f.s)
			flows += len(tableFlows(lazy.Table(), lazy.f.s))
			if lazy.Table() != lazy.Table() {
				t.Fatalf("block %d: a second read rebuilt the table", i)
			}
		}
	}
	if flows == 0 {
		t.Fatal("the scenario never opened a flow")
	}
	if f, ok := eager.f.s.FactByRef(n.facts["n1"]); !ok || eager.Table().InForce(f) {
		t.Fatal("the scenario never let the nodes expire")
	}
}

func TestCheckAtClockWithTolerance(t *testing.T) {
	for _, c := range []struct {
		name  string
		shift func(base, window uint64) uint64
		tol   uint64
		ok    bool
	}{
		{"current", func(base, _ uint64) uint64 { return base }, 0, true},
		{"expired by 3 s, no tolerance", func(base, _ uint64) uint64 { return base - day - 3 }, 0, false},
		{"expired by 3 s, tolerance 2", func(base, _ uint64) uint64 { return base - day - 3 }, 2, false},
		{"expired by 3 s, tolerance 4", func(base, _ uint64) uint64 { return base - day - 3 }, 4, true},
		{"3 s past the window, no tolerance", func(base, w uint64) uint64 { return base + w - day + 3 }, 0, false},
		{"3 s past the window, tolerance 4", func(base, w uint64) uint64 { return base + w - day + 3 }, 4, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newNet(t)
			n.admin("A", "a", "t1", 4, 6)
			base := n.now + 100
			ch := NewChain(n.s, n.f.verify, base-10)
			n.hold = true
			n.now = c.shift(base, n.s.Params().NotAfterWindow)
			n.okErr(n.enroll("A", "a", "n1", "t1"))
			n.now = base
			n.okErr(n.enroll("A", "a", "n2", "t1"))
			txs := n.take()
			_, err := ch.CheckAt(txs[0], base, c.tol)
			if (err == nil) != c.ok {
				t.Fatalf("check: %v", err)
			}
			if !c.ok {
				return
			}
			if _, err := ch.CheckAt(txs[1], base, c.tol); err != nil {
				t.Fatalf("the next operation: %v", err)
			}
			errs := make([]error, 1)
			if err := ch.Propose(txs[1:], base, errs); err != nil {
				t.Fatal(err)
			}
			if _, err := ch.CheckAt(txs[1], base, c.tol); err != ErrCounter {
				t.Fatalf("the pool was not replayed at its own times: %v", err)
			}
		})
	}
}

func TestProbes(t *testing.T) {
	const maxU = ^uint64(0)
	for _, c := range []struct {
		name          string
		t, tol, floor uint64
		want          [3]uint64
	}{
		{"no tolerance", 100, 0, 50, [3]uint64{100, 100, 100}},
		{"inside", 100, 4, 50, [3]uint64{100, 96, 104}},
		{"below the head", 40, 4, 50, [3]uint64{50, 50, 54}},
		{"low edge at the head", 52, 4, 50, [3]uint64{52, 50, 56}},
		{"tolerance above the time", 3, 4, 0, [3]uint64{3, 0, 7}},
		{"overflow", maxU - 1, 4, 0, [3]uint64{maxU - 1, maxU - 5, maxU}},
	} {
		if got := probes(c.t, c.tol, c.floor); got != c.want {
			t.Fatalf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCheckerKeepsPendingAcrossBlock(t *testing.T) {
	for _, c := range []struct {
		name  string
		block func(n *net, pending [][]byte) [][]byte
		next  error
		kept  int
	}{
		{"a block of another author", func(n *net, _ [][]byte) [][]byte {
			n.hold = true
			n.okErr(n.enroll("B", "b", "m1", "t1"))
			return n.take()
		}, nil, 2},
		{"a block with the first pending operation", func(_ *net, pending [][]byte) [][]byte { return pending[:1] }, nil, 1},
		{"an empty block", func(*net, [][]byte) [][]byte { return nil }, nil, 2},
		{"a block that revokes the author's era", func(n *net, _ [][]byte) [][]byte {
			n.hold = true
			n.okErr(n.revokeEra("root", "", "a"))
			return n.take()
		}, ErrCounter, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newNet(t)
			n.admin("A", "a", "t1", 6, 6)
			n.admin("B", "b", "t1", 6, 6)
			ch := NewChain(n.s, n.f.verify, n.now)
			n.hold = true
			n.okErr(n.enroll("A", "a", "n1", "t1"))
			n.okErr(n.enroll("A", "a", "n2", "t1"))
			n.okErr(n.enroll("A", "a", "n3", "t1"))
			txs := n.take()
			for i, tx := range txs[:2] {
				if err := ch.Check(tx); err != nil {
					t.Fatalf("check %d: %v", i, err)
				}
			}
			block := c.block(n, txs[:2])
			n.now++
			errs := make([]error, len(block))
			if _, err := ch.Finalize(block, n.now, errs); err != nil {
				t.Fatal(err)
			}
			noErrors(t, errs)
			if got := pending(ch); got != c.kept {
				t.Fatalf("kept %d pending operations, want %d", got, c.kept)
			}
			err := ch.Check(txs[2])
			if c.next == nil && err != nil || c.next != nil && err == nil {
				t.Fatalf("the next operation of the author: got %v, want %v", err, c.next)
			}
			if err := ch.Check(txs[1]); err == nil {
				t.Fatal("a pending operation was accepted twice")
			}
			if err := ch.Propose(nil, n.now+1, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCheckerCarriesThePoolOneBlock(t *testing.T) {
	for _, c := range []struct {
		name    string
		recheck bool
		kept    int
	}{
		{"a second block without a recheck", false, 0},
		{"a second block after a recheck", true, 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newNet(t)
			n.admin("A", "a", "t1", 6, 6)
			ch := NewChain(n.s, n.f.verify, n.now)
			n.hold = true
			n.okErr(n.enroll("A", "a", "n1", "t1"))
			n.okErr(n.enroll("A", "a", "n2", "t1"))
			txs := n.take()
			check := func() {
				t.Helper()
				for i, tx := range txs {
					if err := ch.Check(tx); err != nil {
						t.Fatalf("check %d: %v", i, err)
					}
				}
			}
			check()
			for i := range 2 {
				n.now++
				if _, err := ch.Finalize(nil, n.now, nil); err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					if got := pending(ch); got != 2 {
						t.Fatalf("the first block kept %d", got)
					}
					if c.recheck {
						ch.ResetPool()
						check()
					}
				}
			}
			if got := pending(ch); got != c.kept {
				t.Fatalf("kept %d, want %d", got, c.kept)
			}
			if err := ch.Check(txs[0]); (err == nil) != (c.kept == 0) {
				t.Fatalf("the first operation again: %v", err)
			}
		})
	}
}

func pending(ch *Chain) int {
	ch.check.carry()
	return len(ch.check.ends)
}

func TestCheckerRecheckBeforeCarry(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 6, 6)
	ch := NewChain(n.s, n.f.verify, n.now)
	n.hold = true
	n.okErr(n.enroll("A", "a", "n1", "t1"))
	n.okErr(n.enroll("A", "a", "n2", "t1"))
	txs := n.take()
	for i, tx := range txs {
		if err := ch.Check(tx); err != nil {
			t.Fatalf("check %d: %v", i, err)
		}
	}
	n.now++
	if _, err := ch.Finalize(nil, n.now, nil); err != nil {
		t.Fatal(err)
	}
	ch.ResetPool()
	for i, tx := range txs {
		if err := ch.Check(tx); err != nil {
			t.Fatalf("recheck %d after the block: %v", i, err)
		}
	}
	if got := len(ch.check.ends); got != 2 {
		t.Fatalf("the pool holds %d after the recheck", got)
	}
}

func TestCheckerCarriesOnlyTheNewOnce(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 6, 6)
	n.admin("B", "b", "t1", 6, 6)
	ch := NewChain(n.s, n.f.verify, n.now)
	n.hold = true
	n.okErr(n.enroll("A", "a", "n1", "t1"))
	a := n.take()
	if err := ch.Check(a[0]); err != nil {
		t.Fatal(err)
	}
	n.now++
	if _, err := ch.Finalize(nil, n.now, nil); err != nil {
		t.Fatal(err)
	}
	n.hold = true
	n.okErr(n.enroll("B", "b", "m1", "t1"))
	b := n.take()
	if err := ch.Check(b[0]); err != nil {
		t.Fatal(err)
	}
	n.now++
	if _, err := ch.Finalize(nil, n.now, nil); err != nil {
		t.Fatal(err)
	}
	if err := ch.Check(a[0]); err != nil {
		t.Fatalf("an operation carried twice without a recheck is still held: %v", err)
	}
	if err := ch.Check(b[0]); err != ErrCounter {
		t.Fatalf("an operation checked after the last block was dropped: %v", err)
	}
}
