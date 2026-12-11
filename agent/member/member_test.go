package member

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

var (
	chainID    = []byte("writ-test")
	errNoReply = errors.New("no reply")
)

func keyPair(t testing.TB) (sig.PrivateKey, op.PubKey) {
	k, err := sig.GenerateKey(sig.Ed25519, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := k.Public()
	pk, err := op.NewPubKey(sig.Ed25519, p.AppendBytes(nil))
	if err != nil {
		t.Fatal(err)
	}
	return k, pk
}

type fakeNode struct {
	key      sig.PrivateKey
	pub      op.PubKey
	wg       [32]byte
	mode     string
	thenGood bool
	noCookie bool
	acks     [][]byte
	nonces   []intro.Nonce
	leaves   [][]byte
	hellos   int
}

func (n *fakeNode) target(addrs ...netip.AddrPort) Target {
	p := n.key.Public()
	return Target{ID: n.pub.ID(), Key: p, WireGuard: n.wg, Addrs: addrs}
}

func mac(from netip.AddrPort, id op.KeyID) intro.MAC {
	b, _ := from.MarshalBinary()
	sum := sha256.Sum256(append(b, id[:]...))
	return intro.MAC(sum[:])
}

type fakeNet struct {
	t      testing.TB
	mu     sync.Mutex
	self   netip.AddrPort
	nodes  map[netip.AddrPort]*fakeNode
	member *sig.PublicKey
}

func (f *fakeNet) answers(n *fakeNode, msg []byte) [][]byte {
	switch intro.Kind(msg) {
	case intro.Hello:
		n.hellos++
		nonce, id, ok := intro.ParseHello(msg)
		if !ok || n.noCookie {
			return nil
		}
		m := mac(f.self, id)
		forged := intro.MAC{0xbb}
		return [][]byte{intro.AppendCookie(nil, &intro.Nonce{0xee}, &id, &forged), intro.AppendCookie(nil, &nonce, &op.KeyID{0xee}, &forged),
			intro.AppendCookie(nil, &nonce, &id, &m)}
	case intro.Introduce:
		var in intro.Introduction
		if err := intro.ParseIntroduce(msg, &in); err != nil || !intro.VerifyIntroduce(msg, f.member) || in.Cookie != mac(f.self, in.Member) {
			f.t.Errorf("a bad introduce: %v", err)
			return nil
		}
		n.nonces = append(n.nonces, in.Nonce)
		d := &in.Delegation
		ack := func(chain []byte, member op.KeyID, notAfter uint64, cookie intro.MAC, nonce intro.Nonce, k *sig.PrivateKey) []byte {
			b, err := intro.AppendAck(nil, chain, &member, notAfter, &cookie, &nonce, k, rand.Reader)
			if err != nil {
				f.t.Fatal(err)
			}
			return b
		}
		good := ack(chainID, in.Member, d.NotAfter, in.Cookie, in.Nonce, &n.key)
		other, _ := keyPair(f.t)
		var out [][]byte
		switch n.mode {
		case "forged":
			out = append(out, ack(chainID, in.Member, d.NotAfter, in.Cookie, in.Nonce, &other))
		case "nonce":
			out = append(out, ack(chainID, in.Member, d.NotAfter, in.Cookie, intro.Nonce{1}, &n.key))
		case "cookie":
			out = append(out, ack(chainID, in.Member, d.NotAfter, intro.MAC{1}, in.Nonce, &n.key))
		case "chain":
			out = append(out, ack([]byte("writ-other"), in.Member, d.NotAfter, in.Cookie, in.Nonce, &n.key))
		case "chainless":
			b, _ := intro.AppendAck(nil, nil, &in.Member, d.NotAfter, &in.Cookie, &in.Nonce, &n.key, rand.Reader)
			out = append(out, b)
		case "notafter":
			out = append(out, ack(chainID, in.Member, d.NotAfter-1, in.Cookie, in.Nonce, &n.key))
		case "member":
			out = append(out, ack(chainID, op.KeyID{7}, d.NotAfter, in.Cookie, in.Nonce, &n.key))
		case "replay":
			out = append(out, n.acks...)
		case "truncated":
			out = append(out, good[:len(good)-1])
		}
		n.acks = append(n.acks, good)
		if n.mode == "" || n.thenGood {
			out = append(out, good)
		}
		return out
	}
	return nil
}

func (f *fakeNet) Ask(ctx context.Context, to netip.AddrPort, msg []byte, match func([]byte) bool) ([]byte, error) {
	f.mu.Lock()
	n := f.nodes[to]
	var replies [][]byte
	if n != nil {
		replies = f.answers(n, msg)
	}
	f.mu.Unlock()
	for _, r := range replies {
		if match(r) {
			return r, nil
		}
	}
	<-ctx.Done()
	return nil, errNoReply
}

func (f *fakeNet) SendTo(to netip.AddrPort, msg []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := f.nodes[to]; n != nil && intro.Kind(msg) == intro.Leave {
		n.leaves = append(n.leaves, bytes.Clone(msg))
	}
	return nil
}

type fixture struct {
	t      testing.TB
	net    *fakeNet
	key    sig.PrivateKey
	d      delegation.Delegation
	h      Handshake
	nodes  []*fakeNode
	addrs  []netip.AddrPort
	member sig.PublicKey
}

func newFixture(t testing.TB, nodes int) *fixture {
	pk, pool := keyPair(t)
	mk, member := keyPair(t)
	f := &fixture{t: t, key: mk, member: mk.Public()}
	f.d = delegation.Delegation{ChainID: chainID, Pool: pool, Member: member, WireGuard: [32]byte{1}, NotAfter: uint64(time.Now().Unix()) + 30*86400, TrustHeight: 2,
		Label: []byte("job")}
	if err := f.d.Sign(&pk, rand.Reader); err != nil {
		t.Fatal(err)
	}
	f.net = &fakeNet{t: t, self: netip.MustParseAddrPort("192.0.2.9:51820"), nodes: map[netip.AddrPort]*fakeNode{}, member: &f.member}
	for i := range nodes {
		k, p := keyPair(t)
		n := &fakeNode{key: k, pub: p, wg: [32]byte{byte(i + 10)}}
		a := netip.AddrPortFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}), 51820)
		f.net.nodes[a] = n
		f.nodes = append(f.nodes, n)
		f.addrs = append(f.addrs, a)
	}
	f.h = Handshake{ChainID: chainID, Delegation: &f.d, Key: &f.key, Net: f.net, Rand: rand.Reader}
	return f
}

func quick() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 200*time.Millisecond)
}

func TestJoin(t *testing.T) {
	f := newFixture(t, 1)
	n := f.nodes[0]
	tg := n.target(f.addrs[0])
	for range 2 {
		ctx, cancel := quick()
		at, cookie, err := f.h.Join(ctx, &tg)
		cancel()
		if err != nil || at != f.addrs[0] || cookie != mac(f.net.self, f.d.Member.ID()) {
			t.Fatalf("join: %v %v", at, err)
		}
	}
	if len(n.nonces) != 2 || n.nonces[0] == n.nonces[1] || n.nonces[0] == (intro.Nonce{}) {
		t.Fatalf("introductions reuse a nonce: %x", n.nonces)
	}
}

func TestJoinRefusesAcks(t *testing.T) {
	for _, mode := range []string{"forged", "nonce", "cookie", "chain", "chainless", "notafter", "member", "replay", "truncated"} {
		f := newFixture(t, 1)
		n := f.nodes[0]
		tg := n.target(f.addrs[0])
		if mode == "replay" {
			ctx, cancel := quick()
			if _, _, err := f.h.Join(ctx, &tg); err != nil {
				t.Fatal(err)
			}
			cancel()
		}
		n.mode = mode
		ctx, cancel := quick()
		if _, _, err := f.h.Join(ctx, &tg); !errors.Is(err, ErrNoAck) {
			t.Errorf("%s: %v", mode, err)
		}
		cancel()
		n.thenGood = true
		ctx, cancel = quick()
		if at, _, err := f.h.Join(ctx, &tg); err != nil || at != f.addrs[0] {
			t.Errorf("%s ahead of the genuine ack: %v", mode, err)
		}
		cancel()
	}
}

func TestJoinAddresses(t *testing.T) {
	f := newFixture(t, 1)
	dead := netip.MustParseAddrPort("198.51.100.1:51820")
	tg := f.nodes[0].target(dead, f.addrs[0])
	ctx, cancel := quick()
	defer cancel()
	if at, _, err := f.h.Join(ctx, &tg); err != nil || at != f.addrs[0] {
		t.Fatalf("the answering address: %v %v", at, err)
	}
	tg.Addrs = []netip.AddrPort{dead}
	if _, _, err := f.h.Join(ctx, &tg); !errors.Is(err, ErrNoCookie) {
		t.Fatalf("no address answered: %v", err)
	}
	tg.Addrs = nil
	if _, _, err := f.h.Join(ctx, &tg); !errors.Is(err, ErrNoAddr) {
		t.Fatalf("no address: %v", err)
	}
}

func TestLeave(t *testing.T) {
	f := newFixture(t, 1)
	n := f.nodes[0]
	last := intro.MAC{3}
	for _, answers := range []bool{true, false} {
		n.noCookie = !answers
		n.leaves = nil
		ctx, cancel := quick()
		if err := f.h.Leave(ctx, f.addrs[0], last); err != nil {
			t.Fatal(err)
		}
		cancel()
		if len(n.leaves) != 1 || !intro.VerifyLeave(n.leaves[0], &f.member) {
			t.Fatalf("leave: %x", n.leaves)
		}
		id, cookie, _ := intro.LeaveHeader(n.leaves[0])
		want := last
		if answers {
			want = mac(f.net.self, f.d.Member.ID())
		}
		if id != f.d.Member.ID() || cookie != want {
			t.Fatalf("leave with cookie %x, want %x", cookie, want)
		}
	}
}

func TestBackoff(t *testing.T) {
	b := NewBook(Timing{Retry: time.Second, RetryMax: 8 * time.Second, Reintroduce: time.Minute, Stall: 3 * time.Minute}, rand.Reader)
	for _, c := range []struct {
		attempts int
		lo, hi   time.Duration
	}{{1, 500 * time.Millisecond, time.Second}, {2, time.Second, 2 * time.Second}, {3, 2 * time.Second, 4 * time.Second},
		{4, 4 * time.Second, 8 * time.Second}, {9, 4 * time.Second, 8 * time.Second}, {200, 4 * time.Second, 8 * time.Second}} {
		seen := map[time.Duration]bool{}
		for range 64 {
			d := b.backoff(c.attempts)
			if d < c.lo || d > c.hi {
				t.Fatalf("attempt %d: %v outside [%v, %v]", c.attempts, d, c.lo, c.hi)
			}
			seen[d] = true
		}
		if len(seen) < 2 {
			t.Fatalf("attempt %d: no jitter", c.attempts)
		}
	}
}

func TestBook(t *testing.T) {
	f := newFixture(t, 3)
	b := NewBook(Timing{Retry: time.Second, RetryMax: 8 * time.Second, Reintroduce: 10 * time.Minute, Stall: 3 * time.Minute}, rand.Reader)
	now := time.Unix(1000, 0)
	targets := []Target{f.nodes[0].target(f.addrs[0]), f.nodes[1].target(f.addrs[1]), f.nodes[2].target()}
	b.Set(targets, now)
	due := b.Due(now, nil, 1)
	if len(due) != 1 || due[0].ID != targets[0].ID {
		t.Fatalf("due beyond the limit: %v", due)
	}
	if due = b.Due(now, nil, 8); len(due) != 1 || due[0].ID != targets[1].ID {
		t.Fatalf("a busy or addressless target is due: %v", due)
	}
	gen := b.Generation()
	if b.Done(targets[0].ID, f.addrs[0], intro.MAC{1}, nil, now) != true || b.Generation() == gen {
		t.Fatal("a join did not publish")
	}
	if a, ok := b.Endpoint(&targets[0].WireGuard); !ok || a != f.addrs[0].String() {
		t.Fatalf("endpoint %q", a)
	}
	if _, ok := b.Endpoint(&targets[1].WireGuard); ok {
		t.Fatal("an endpoint for a node not joined")
	}
	b.Done(targets[1].ID, netip.AddrPort{}, intro.MAC{}, ErrNoAck, now)
	if due = b.Due(now.Add(400*time.Millisecond), nil, 8); len(due) != 0 {
		t.Fatalf("due before the backoff: %v", due)
	}
	if due = b.Due(now.Add(time.Second), nil, 8); len(due) != 1 || due[0].ID != targets[1].ID {
		t.Fatalf("not due after the backoff: %v", due)
	}
	b.Done(targets[1].ID, netip.AddrPort{}, intro.MAC{}, ErrNoAck, now.Add(time.Second))
	has := func(due []Target, id op.KeyID) bool {
		for _, d := range due {
			if d.ID == id {
				return true
			}
		}
		return false
	}
	stall := now.Add(3 * time.Minute)
	recent := []Activity{{WireGuard: targets[0].WireGuard, Last: stall.Add(-time.Minute)}}
	if due = b.Due(stall.Add(-time.Second), nil, 8); has(due, targets[0].ID) || !has(due, targets[1].ID) {
		t.Fatalf("a joined node due before it can stall: %v", due)
	}
	b.Done(targets[1].ID, netip.AddrPort{}, intro.MAC{}, ErrNoAck, stall.Add(-time.Second))
	if due = b.Due(stall, recent, 8); has(due, targets[0].ID) {
		t.Fatalf("a node with recent handshakes is due: %v", due)
	}
	if due = b.Due(stall, []Activity{{WireGuard: targets[1].WireGuard, Last: stall}}, 8); !has(due, targets[0].ID) {
		t.Fatalf("a stalled node is not due: %v", due)
	}
	if b.Done(targets[0].ID, f.addrs[0], intro.MAC{2}, nil, stall) {
		t.Fatal("a reintroduction at the same address published")
	}
	b.Done(targets[1].ID, netip.AddrPort{}, intro.MAC{}, ErrNoAck, stall)
	fresh := []Activity{{WireGuard: targets[0].WireGuard, Last: stall.Add(10 * time.Minute)}}
	if due = b.Due(stall.Add(10*time.Minute-time.Second), fresh, 8); has(due, targets[0].ID) {
		t.Fatalf("reintroduced before its time: %v", due)
	}
	if due = b.Due(stall.Add(10*time.Minute), fresh, 8); !has(due, targets[0].ID) {
		t.Fatalf("reintroduction not due: %v", due)
	}
	moved := netip.MustParseAddrPort("198.51.100.7:4000")
	if !b.Done(targets[0].ID, moved, intro.MAC{2}, nil, stall.Add(10*time.Minute)) {
		t.Fatal("a moved node did not publish")
	}
	if a, _ := b.Endpoint(&targets[0].WireGuard); a != moved.String() {
		t.Fatalf("endpoint %q after a move", a)
	}
	c := &dataplane.Config{Peers: []dataplane.Peer{{Node: 1, WireGuard: targets[0].WireGuard}, {Node: 2, WireGuard: targets[1].WireGuard}}}
	if r := b.Restrict(c); len(r.Peers) != 1 || r.Peers[0].Node != 1 || len(c.Peers) != 2 {
		t.Fatalf("restricted to %v", r.Peers)
	}
	gen = b.Generation()
	b.Set(targets[1:], stall)
	if b.Generation() == gen || len(b.Joined()) != 0 {
		t.Fatal("a joined node gone from the plan is kept")
	}
	if _, ok := b.Endpoint(&targets[0].WireGuard); ok {
		t.Fatal("the endpoint of a node gone from the plan is kept")
	}
}

type fakeAnchor struct {
	mu      sync.Mutex
	answer  func(q *endpoint.MemberQuery) []byte
	queries int
}

func (a *fakeAnchor) MemberQuery(_ context.Context, b []byte) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.queries++
	q, err := endpoint.DecodeMemberQuery(b, 16)
	if err != nil {
		return nil, err
	}
	return a.answer(&q), nil
}

func (f *fixture) record(n *fakeNode, k *sig.PrivateKey, seq uint64, chain []byte, addrs ...netip.AddrPort) *endpoint.Record {
	r := &endpoint.Record{Node: n.pub, Seq: seq, Height: 5}
	if err := r.SetAddrs(addrs); err != nil {
		f.t.Fatal(err)
	}
	if err := r.Sign(k, chain, rand.Reader); err != nil {
		f.t.Fatal(err)
	}
	return r
}

type clocks struct {
	mu   sync.Mutex
	now  time.Time
	wall time.Time
}

func (c *clocks) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clocks) Wall() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wall
}

func (c *clocks) set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

type woken struct {
	mu   sync.Mutex
	sets map[[32]byte]string
	n    int
}

func (w *woken) set(k *[32]byte, a string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sets[*k] = a
	return nil
}

func (w *woken) wake() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.n++
}

func (f *fixture) worker(anchor Anchor, clk *clocks, w *woken) (*Worker, *Book) {
	tm := Timing{Retry: 20 * time.Millisecond, RetryMax: 80 * time.Millisecond, Reintroduce: time.Hour, Stall: time.Hour}
	book := NewBook(tm, rand.Reader)
	targets := make([]Target, len(f.nodes))
	for i, n := range f.nodes {
		targets[i] = n.target()
	}
	wk, err := NewWorker(Config{Handshake: f.h, Timing: tm, Tick: 5 * time.Millisecond, Timeout: 50 * time.Millisecond, Directory: time.Hour,
		LeaveTimeout: 100 * time.Millisecond, Parallel: 2, MaxTargets: 16, Usable: func(a netip.AddrPort) bool { return endpoint.Valid(a) }, Anchors: []Anchor{anchor},
		Now: clk.Now, Wall: time.Now, Log: slog.New(slog.DiscardHandler),
		Snapshot: func(context.Context) (Snapshot, bool, error) {
			return Snapshot{Height: 5, Hash: [32]byte{5}, Targets: targets}, true, nil
		},
		Activity: func(d []Activity) []Activity { return d }, SetEndpoint: w.set, Wake: w.wake}, book)
	if err != nil {
		f.t.Fatal(err)
	}
	return wk, book
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for start := time.Now(); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Since(start) > 5*time.Second {
			t.Fatalf("%s: not within 5s", what)
		}
	}
}

func (f *fixture) locked(fn func()) {
	f.net.mu.Lock()
	defer f.net.mu.Unlock()
	fn()
}

func TestWorker(t *testing.T) {
	f := newFixture(t, 3)
	other, _ := keyPair(t)
	f.nodes[1].noCookie = true
	stranger, sp := keyPair(t)
	var anchor *fakeAnchor
	anchor = &fakeAnchor{answer: func(q *endpoint.MemberQuery) []byte {
		if len(q.Targets) != 3 || q.Delegation.Member.ID() != f.d.Member.ID() || !q.Verify(&f.member, chainID, nil) {
			t.Errorf("a query for %d targets that does not verify", len(q.Targets))
		}
		if anchor.queries%2 == 0 {
			return endpoint.AppendAnswer(nil, []*endpoint.Record{
				f.record(f.nodes[2], &f.nodes[2].key, 2, []byte("writ-other"), f.addrs[2]),
				f.record(&fakeNode{pub: sp}, &stranger, 1, chainID, f.addrs[2]),
			})
		}
		return endpoint.AppendAnswer(nil, []*endpoint.Record{
			f.record(f.nodes[0], &f.nodes[0].key, 1, chainID, f.addrs[0]),
			f.record(f.nodes[1], &f.nodes[1].key, 1, chainID, f.addrs[1]),
			f.record(f.nodes[2], &other, 1, chainID, f.addrs[2]),
		})
	}}
	clk := &clocks{now: time.Unix(1_700_000_000, 0)}
	w := &woken{sets: map[[32]byte]string{}}
	wk, book := f.worker(anchor, clk, w)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- wk.Run(ctx) }()
	eventually(t, "joined the first node", func() bool { return len(book.Joined()) == 1 })
	eventually(t, "asked again for the node without an address", func() bool {
		anchor.mu.Lock()
		defer anchor.mu.Unlock()
		return anchor.queries >= 3
	})
	eventually(t, "retried the silent node", func() bool {
		var hellos int
		f.locked(func() { hellos = f.nodes[1].hellos })
		return hellos >= 3
	})
	if _, ok := book.Endpoint(&f.nodes[2].wg); ok {
		t.Fatal("joined a node from a record it did not sign")
	}
	var tried int
	f.locked(func() { tried = f.nodes[2].hellos })
	if tried != 0 {
		t.Fatal("introduced to an address from a forged record")
	}
	f.locked(func() { f.nodes[1].noCookie = false })
	eventually(t, "joined the node after retries", func() bool { return len(book.Joined()) == 2 })
	w.mu.Lock()
	if w.sets[f.nodes[0].wg] != f.addrs[0].String() || w.n < 2 {
		t.Fatalf("endpoints %v, woken %d times", w.sets, w.n)
	}
	w.mu.Unlock()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("run: %v", err)
	}
	f.locked(func() {
		for i, n := range f.nodes[:2] {
			if len(n.leaves) != 1 || !intro.VerifyLeave(n.leaves[0], &f.member) {
				t.Fatalf("node %d got %d leaves", i, len(n.leaves))
			}
		}
		if len(f.nodes[2].leaves) != 0 {
			t.Fatal("left a node never joined")
		}
	})
}

func TestWorkerStopsAtNotAfter(t *testing.T) {
	f := newFixture(t, 1)
	anchor := &fakeAnchor{answer: func(*endpoint.MemberQuery) []byte {
		return endpoint.AppendAnswer(nil, []*endpoint.Record{f.record(f.nodes[0], &f.nodes[0].key, 1, chainID, f.addrs[0])})
	}}
	clk := &clocks{now: time.Unix(int64(f.d.NotAfter)-100, 0)}
	wk, book := f.worker(anchor, clk, &woken{sets: map[[32]byte]string{}})
	done := make(chan error, 1)
	go func() { done <- wk.Run(context.Background()) }()
	eventually(t, "joined", func() bool { return len(book.Joined()) == 1 })
	clk.set(time.Unix(int64(f.d.NotAfter)-1, 0))
	select {
	case err := <-done:
		t.Fatalf("stopped a second before NotAfter with %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	clk.set(time.Unix(int64(f.d.NotAfter), 0))
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("stopped with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still running after NotAfter")
	}
	f.locked(func() {
		if len(f.nodes[0].leaves) != 1 {
			t.Fatalf("%d leaves at NotAfter", len(f.nodes[0].leaves))
		}
	})
	expired, _ := f.worker(anchor, &clocks{now: time.Unix(int64(f.d.NotAfter), 0)}, &woken{sets: map[[32]byte]string{}})
	if err := expired.Run(context.Background()); err != nil {
		t.Fatalf("an expired delegation: %v", err)
	}
	f.locked(func() {
		if f.nodes[0].hellos != 1+1 {
			t.Fatalf("an expired member introduced itself: %d hellos", f.nodes[0].hellos)
		}
	})
}

func TestNewWorkerRefuses(t *testing.T) {
	f := newFixture(t, 1)
	wk, _ := f.worker(&fakeAnchor{}, &clocks{}, &woken{})
	for name, edit := range map[string]func(*Config){
		"no delegation":   func(c *Config) { c.Handshake.Delegation = nil },
		"no chain":        func(c *Config) { c.Handshake.ChainID = nil },
		"no anchors":      func(c *Config) { c.Anchors = nil },
		"retry ceiling":   func(c *Config) { c.Timing.RetryMax = c.Timing.Retry / 2 },
		"no parallelism":  func(c *Config) { c.Parallel = 0 },
		"no targets":      func(c *Config) { c.MaxTargets = 0 },
		"no leave time":   func(c *Config) { c.LeaveTimeout = 0 },
		"no wall clock":   func(c *Config) { c.Wall = nil },
		"no stall":        func(c *Config) { c.Timing.Stall = 0 },
		"no reintroduces": func(c *Config) { c.Timing.Reintroduce = 0 },
	} {
		c := wk.cfg
		edit(&c)
		if _, err := NewWorker(c, NewBook(c.Timing, rand.Reader)); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewWorker(wk.cfg, nil); !errors.Is(err, ErrConfig) {
		t.Fatal("no book")
	}
}

var _ io.Reader = rand.Reader

func TestWorkerDirectoryBackoff(t *testing.T) {
	f := newFixture(t, 3)
	published := 1
	var seqs []uint64
	anchor := &fakeAnchor{answer: func(q *endpoint.MemberQuery) []byte {
		seqs = append(seqs, q.Seq)
		var rs []*endpoint.Record
		for i := range published {
			rs = append(rs, f.record(f.nodes[i], &f.nodes[i].key, 1, chainID, f.addrs[i]))
		}
		return endpoint.AppendAnswer(nil, rs)
	}}
	origin := time.Unix(1_700_000_000, 0)
	clk := &clocks{now: origin, wall: origin}
	wk, _ := f.worker(anchor, clk, &woken{sets: map[[32]byte]string{}})
	wk.cfg.Directory, wk.cfg.Wall = 320*time.Millisecond, clk.Wall
	targets := []Target{f.nodes[0].target(), f.nodes[1].target()}
	wk.cfg.Snapshot = func(context.Context) (Snapshot, bool, error) {
		return Snapshot{Height: 5, Targets: targets}, true, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		wk.wg.Wait()
	}()
	var at []time.Duration
	run := func(until time.Duration) {
		at = at[:0]
		start := clk.Wall()
		for clk.Wall().Sub(start) < until {
			before := anchor.queries
			wk.round(ctx)
			if anchor.queries != before {
				at = append(at, clk.Wall().Sub(start))
			}
			clk.mu.Lock()
			clk.wall = clk.wall.Add(5 * time.Millisecond)
			clk.mu.Unlock()
		}
	}
	gaps := func() []time.Duration {
		var out []time.Duration
		for i := 1; i < len(at); i++ {
			out = append(out, at[i]-at[i-1])
		}
		return out
	}
	prefix := func(g []time.Duration, want ...time.Duration) bool {
		if len(g) < len(want) {
			return false
		}
		for i, w := range want {
			if g[i] != w*time.Millisecond {
				return false
			}
		}
		return true
	}
	run(2 * time.Second)
	if g := gaps(); !prefix(g, 20, 40, 80, 160, 320, 320) {
		t.Fatalf("query gaps %v while a node has no record, want doubling up to the directory interval", g)
	}
	for i := 1; i < len(seqs); i++ {
		if seqs[i] <= seqs[i-1] {
			t.Fatalf("sequence numbers do not grow: %v", seqs)
		}
	}
	published = 2
	run(time.Second)
	if g := gaps(); len(g) == 0 || !prefix(g[1:], 320) {
		t.Fatalf("gaps %v once every node has a record, want the directory interval", g)
	}
	targets = append(targets, f.nodes[2].target())
	run(time.Second)
	if g := gaps(); len(at) == 0 || at[0] != 0 || !prefix(g, 40, 80, 160) {
		t.Fatalf("a new node without a record: queries at %v, want at once and backing off from the retry interval", at)
	}
}

func TestLeavePending(t *testing.T) {
	f := newFixture(t, 2)
	f.nodes[1].mode = "forged"
	anchor := &fakeAnchor{answer: func(*endpoint.MemberQuery) []byte {
		return endpoint.AppendAnswer(nil, []*endpoint.Record{f.record(f.nodes[0], &f.nodes[0].key, 1, chainID, f.addrs[0]),
			f.record(f.nodes[1], &f.nodes[1].key, 1, chainID, f.addrs[1])})
	}}
	wk, book := f.worker(anchor, &clocks{now: time.Unix(1_700_000_000, 0)}, &woken{sets: map[[32]byte]string{}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- wk.Run(ctx) }()
	eventually(t, "joined one node and introduced to the other", func() bool {
		var sent int
		f.locked(func() { sent = len(f.nodes[1].nonces) })
		return len(book.Joined()) == 1 && sent > 0
	})
	cancel()
	<-done
	f.locked(func() {
		for i, n := range f.nodes {
			if len(n.leaves) != 1 || !intro.VerifyLeave(n.leaves[0], &f.member) {
				t.Fatalf("node %d got %d leaves", i, len(n.leaves))
			}
		}
	})
}
