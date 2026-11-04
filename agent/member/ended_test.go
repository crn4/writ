package member

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

const epoch = 1_800_000_000

type world struct {
	t        *testing.T
	s        *state.State
	f        *fold.Fold
	now      uint64
	keys     map[string]sig.PrivateKey
	counters map[string]uint64
	facts    map[string]op.FactRef
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func path(p string) op.Path { return must(op.NewPath(strings.Split(p, "/")...)) }

func (w *world) pub(name string) op.PubKey {
	k, ok := w.keys[name]
	if !ok {
		seed := sha256.Sum256([]byte(name))
		k = must(sig.NewPrivateKey(sig.Ed25519, seed[:]))
		w.keys[name] = k
	}
	p := k.Public()
	return must(op.NewPubKey(sig.Ed25519, p.AppendBytes(nil)))
}

func (w *world) send(author string, kind op.Kind, cosign []string, body func(*op.Body)) {
	w.t.Helper()
	o := op.Op{ChainID: chainID, NotAfter: w.now + params.Day, Kind: kind}
	if author != "root" {
		o.Author, o.HasEra, o.Era = w.pub(author).ID(), true, op.EraRef{Counter: 1}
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
	var e op.Envelope
	lim := w.s.Params().Limits
	if err := e.Decode(op.AppendEnvelope(nil, &o, root, sigs), &lim); err != nil {
		w.t.Fatal(err)
	}
	if err := w.f.Apply(&e, w.now); err != nil {
		w.t.Fatal(err)
	}
	w.s.Commit()
	if !kind.IsRevoke() {
		w.counters[author] = o.Counter
	}
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, now: epoch, keys: map[string]sig.PrivateKey{}, counters: map[string]uint64{}, facts: map[string]op.FactRef{}}
	w.s = must(state.New(&state.Genesis{ChainID: chainID, Params: params.Default(), RootKeys: []op.PubKey{w.pub("root")}, Threshold: 1,
		Anchors: []op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: w.pub("anchor")}}}))
	w.s.Commit()
	w.f = fold.New(w.s, fold.Ed25519P256{})
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	caps := must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area}, op.Cap{Action: op.ActPool, Area: area}))
	w.send("root", op.KindGrant, []string{"A"}, func(b *op.Body) {
		b.Grant = op.Grant{Subject: w.pub("A"), Label: []byte("a"), Caps: caps, NodeLimit: 8, DeviceLimit: 8, FactLimit: 50,
			Term: epoch + 30*params.Day, Guards: must(op.NewSubjects())}
	})
	w.send("A", op.KindEnroll, []string{"srv"}, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: w.pub("srv"), WireGuard: [32]byte{9}, Owner: op.Owner{Area: path("t1")}, Name: []byte("srv"),
			Tags: must(op.NewPaths(path("t1/srv")))}
	})
	w.send("A", op.KindPool, []string{"ci"}, func(b *op.Body) {
		b.Pool = op.Pool{Key: w.pub("ci"), Tags: must(op.NewPaths(path("t1/ci"))), Owner: path("t1"), MemberLimit: 2}
	})
	w.facts["pool"] = op.FactRef{Author: w.pub("A").ID(), Counter: w.counters["A"]}
	w.send("A", op.KindAssert, nil, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1/ci")}, Destination: op.Tag{Path: path("t1/srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	w.facts["allow"] = op.FactRef{Author: w.pub("A").ID(), Counter: w.counters["A"]}
	return w
}

func (w *world) delegation(pool string) *delegation.Delegation {
	return &delegation.Delegation{ChainID: chainID, Pool: w.pub(pool), Member: w.pub("job"), NotAfter: w.now + params.Day}
}

func TestEnded(t *testing.T) {
	window := params.Default().OrphanWindow
	term := uint64(epoch + 30*params.Day)
	for _, c := range []struct {
		name  string
		pool  string
		edit  func(w *world)
		at    func(w *world) uint64
		regen uint64
		want  error
	}{
		{name: "in force", want: nil},
		{name: "the rule linking the pool removed", edit: func(w *world) {
			w.send("A", op.KindRetract, nil, func(b *op.Body) { b.Retract = op.Retract{Facts: must(op.NewFactRefs(w.facts["allow"]))} })
		}},
		{name: "a pool the state does not know", pool: "unknown"},
		{name: "the pool retired", edit: func(w *world) {
			w.send("A", op.KindRetire, nil, func(b *op.Body) { b.Retire = op.Retire{Node: w.facts["pool"]} })
		}, want: ErrRetired},
		{name: "the era revoked, the pool an orphan that can still be adopted", edit: func(w *world) {
			w.send("root", op.KindRevokeEra, nil, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: op.EraRef{Counter: 1}} })
		}, at: func(w *world) uint64 { return w.now + window - 1 }},
		{name: "the era revoked and the orphan window over", edit: func(w *world) {
			w.send("root", op.KindRevokeEra, nil, func(b *op.Body) { b.RevokeEra = op.RevokeEra{Era: op.EraRef{Counter: 1}} })
		}, at: func(w *world) uint64 { return w.now + window }, want: ErrRetired},
		{name: "the era past its term, the pool an orphan that can still be adopted", at: func(*world) uint64 { return term + window - 1 }},
		{name: "the era past its term and the orphan window over", at: func(*world) uint64 { return term + window }, want: ErrRetired},
		{name: "a Regenesis to another chain id", edit: func(w *world) {
			w.s.Regenesis([]byte("writ-next"), 1, nil)
		}, want: ErrRegenesis},
		{name: "a Regenesis number past the one the member started with", regen: 1, want: ErrRegenesis},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			if c.edit != nil {
				c.edit(w)
			}
			at := w.now
			if c.at != nil {
				at = c.at(w)
			}
			pool := c.pool
			if pool == "" {
				pool = "ci"
			}
			start := w.s.Control().Regenesis
			if c.regen > 0 {
				w.s.Regenesis([]byte("writ-next"), 1, nil)
				w.s.Regenesis(chainID, 1, nil)
				start = w.s.Control().Regenesis - c.regen
			}
			if err := ended(w.s, at, w.delegation(pool), start); !errors.Is(err, c.want) {
				t.Fatalf("ended: %v, want %v", err, c.want)
			}
		})
	}
}

type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestWorkerEnds(t *testing.T) {
	for _, c := range []struct {
		name  string
		snap  Snapshot
		ok    bool
		cause error
	}{
		{name: "the pool retired", snap: Snapshot{Fresh: true, Ended: ErrRetired}, cause: ErrRetired},
		{name: "a Regenesis", snap: Snapshot{Fresh: true, Ended: ErrRegenesis}, cause: ErrRegenesis},
		{name: "the rule linking the pool removed", snap: Snapshot{Fresh: true, Height: 6}, ok: true},
		{name: "stale", snap: Snapshot{}},
		{name: "the pool retired in a stale view", snap: Snapshot{Ended: ErrRetired}},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, 1)
			anchor := &fakeAnchor{answer: func(*endpoint.MemberQuery) []byte {
				return endpoint.AppendAnswer(nil, []*endpoint.Record{f.record(f.nodes[0], &f.nodes[0].key, 1, chainID, f.addrs[0])})
			}}
			wk, book := f.worker(anchor, &clocks{now: time.Unix(1_700_000_000, 0)}, &woken{sets: map[[32]byte]string{}})
			logs := &syncLog{}
			wk.cfg.Log = slog.New(slog.NewTextHandler(logs, nil))
			var mu sync.Mutex
			switched := false
			joined := wk.cfg.Snapshot
			wk.cfg.Snapshot = func(ctx context.Context) (Snapshot, bool, error) {
				mu.Lock()
				defer mu.Unlock()
				if switched {
					return c.snap, c.ok, nil
				}
				s, ok, err := joined(ctx)
				s.Fresh = true
				return s, ok, err
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- wk.Run(ctx) }()
			eventually(t, "joined", func() bool { return len(book.Joined()) == 1 })
			mu.Lock()
			switched = true
			mu.Unlock()
			if c.cause == nil {
				select {
				case err := <-done:
					t.Fatalf("stopped with %v on a cause that can pass", err)
				case <-time.After(40 * wk.cfg.Tick):
				}
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("run: %v", err)
				}
				return
			}
			select {
			case err := <-done:
				if !errors.Is(err, ErrEnded) || !errors.Is(err, c.cause) {
					t.Fatalf("stopped with %v, want %v and %v", err, ErrEnded, c.cause)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("still running")
			}
			f.locked(func() {
				if len(f.nodes[0].leaves) != 1 || !intro.VerifyLeave(f.nodes[0].leaves[0], &f.member) {
					t.Fatalf("%d leaves before stopping for good", len(f.nodes[0].leaves))
				}
			})
			if l := logs.String(); !strings.Contains(l, "the delegation can never work again") || !strings.Contains(l, c.cause.Error()) {
				t.Fatalf("log %q names no cause", l)
			}
		})
	}
}
