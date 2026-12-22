package members

import (
	"crypto/rand"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
)

func (w *world) reason(m *member) reason {
	w.t.Helper()
	var in intro.Introduction
	b := m.introduce(w.t)
	w.ok(intro.ParseIntroduce(b, &in))
	var pool = w.fid("s1")
	return w.reg.check(&in, &pool, w.now)
}

func (w *world) join(m *member) {
	w.t.Helper()
	w.deliver(m.introduce(w.t))
	if !w.has(m) {
		w.t.Fatalf("%x not accepted: %v", m.id(), w.reason(m))
	}
}

func (m *member) leave(t *testing.T) []byte {
	t.Helper()
	return must(intro.AppendLeave(nil, &intro.MAC{}, &m.key, rand.Reader))
}

func TestRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  Config
		run  func(w *world) *member
		want reason
	}{
		{"a linked pool's member", Config{}, func(w *world) *member { w.attach(); return w.delegate("p1", "m1", 1, 3600) }, accepted},
		{"before the first plan", Config{}, func(w *world) *member { return w.delegate("p1", "m1", 1, 3600) }, noView},
		{"a node key as the pool", Config{}, func(w *world) *member { w.attach(); return w.delegate("s2", "m1", 1, 3600) }, notPool},
		{"a key the state does not hold as the pool", Config{}, func(w *world) *member { w.attach(); return w.delegate("px", "m1", 1, 3600) }, notPool},
		{"a retired pool", Config{}, func(w *world) *member { w.retire("p1"); w.attach(); return w.delegate("p1", "m1", 1, 3600) }, retired},
		{"a node no rule links to the pool", Config{}, func(w *world) *member { w.self = "s3"; w.attach(); return w.delegate("p1", "m1", 1, 3600) }, unlinked},
		{"an unlinked node", Config{}, func(w *world) *member { w.retract("allow1"); w.attach(); return w.delegate("p1", "m1", 1, 3600) }, unlinked},
		{"a personal device", Config{}, func(w *world) *member { w.self = "lap"; w.attach(); return w.delegate("p1", "m1", 1, 3600) }, personal},
		{"another chain", Config{}, func(w *world) *member {
			w.attach()
			other := newWorld(w.t, "writ-next", Config{})
			return other.delegate("p1", "m1", 1, 3600)
		}, otherChain},
		{"expired", Config{}, func(w *world) *member { w.attach(); return w.delegate("p1", "m1", 1, 0) }, expired},
		{"a day", Config{}, func(w *world) *member { w.attach(); return w.delegate("p1", "m1", 1, delegation.MaxLifetime) }, accepted},
		{"longer than a day", Config{}, func(w *world) *member { w.attach(); return w.delegate("p1", "m1", 1, delegation.MaxLifetime+1) }, tooLong},
		{"a node's key as the member", Config{}, func(w *world) *member { w.attach(); return w.delegate("p1", "s2", 1, 3600) }, knownKey},
		{"this node's key as the member", Config{}, func(w *world) *member { w.attach(); return w.delegate("p1", "s1", 1, 3600) }, knownKey},
		{"another pool's key as the member", Config{}, func(w *world) *member { w.attach(); return w.delegate("p1", "p2", 1, 3600) }, knownKey},
		{"a node's WireGuard key", Config{}, func(w *world) *member {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			m.d.WireGuard = [32]byte{2}
			w.ok(m.d.Sign(&m.poolBy, rand.Reader))
			return m
		}, knownKey},
		{"a standing member's WireGuard key", Config{}, func(w *world) *member {
			w.attach()
			w.join(w.delegate("p1", "m1", 1, 3600))
			return w.delegate("p1", "m2", 1, 3600)
		}, taken},
		{"a member that left", Config{}, func(w *world) *member {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			w.deliver(m.leave(w.t))
			return m
		}, left},
		{"the node is full", Config{MaxMembers: 2, Deny: 32, Queue: 4, Idle: 5 * time.Minute}, func(w *world) *member {
			w.attach()
			w.join(w.delegate("p1", "m1", 1, 3600))
			w.join(w.delegate("p2", "m3", 3, 3600))
			return w.delegate("p1", "m2", 2, 3600)
		}, full},
		{"the pool is full on this node", Config{}, func(w *world) *member {
			w.attach()
			w.join(w.delegate("p2", "m3", 3, 3600))
			return w.delegate("p2", "m4", 4, 3600)
		}, poolFull},
		{"the node's limit binds a pool with a larger one", Config{MaxMembers: 1, Deny: 16, Queue: 4, Idle: 5 * time.Minute}, func(w *world) *member {
			w.attach()
			w.join(w.delegate("p1", "m1", 1, 3600))
			return w.delegate("p1", "m2", 2, 3600)
		}, full},
		{"a member being verified", Config{}, func(w *world) *member {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.reg.queue <- request(m.introduce(w.t))
			w.reg.Admit()
			return m
		}, pendingAlready},
		{"after staleness", Config{}, func(w *world) *member {
			w.attach()
			w.reg.Clear()
			return w.delegate("p1", "m1", 1, 3600)
		}, noView},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, "writ-test", c.cfg)
			m := c.run(w)
			if got := w.reason(m); got != c.want {
				t.Fatalf("reason %d, want %d", got, c.want)
			}
			before := len(w.reg.entries)
			w.settle()
			w.deliver(m.introduce(t))
			if joined := len(w.reg.entries) > before; joined != (c.want == accepted || c.want == pendingAlready) {
				t.Fatalf("joined %v", joined)
			}
		})
	}
}

func (w *world) verifyAck(t *testing.T, b []byte, m *member, cookie intro.MAC, nonce intro.Nonce) {
	t.Helper()
	nk := w.keys["s1"]
	np := nk.Public()
	a, ok := intro.ParseAck(b)
	if !ok || !intro.VerifyAck(b, w.chain, &np) || a.Member != m.id() || a.NotAfter != m.d.NotAfter || a.Cookie != cookie || a.Nonce != nonce {
		t.Fatalf("ack %x", b)
	}
}

func TestRegistry(t *testing.T) {
	for _, c := range []struct {
		name string
		cfg  Config
		run  func(t *testing.T, w *world)
	}{
		{"an accepted member is a peer of the node", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			if len(w.sent) != 1 || w.sent[0].to != src {
				t.Fatalf("sent %v", w.sent)
			}
			w.verifyAck(t, w.sent[0].b, m, intro.MAC{1}, intro.Nonce{3})
			c := w.attach()
			addr := dataplane.MemberAddress(w.s.Params().NetworkPrefix, w.pub("p1").Bytes, m.d.Member.Bytes)
			if f, _, ok := c.Peer(&addr); !ok || f != w.fid("p1") || len(c.Members) != 1 || c.Members[0].WireGuard != m.d.WireGuard {
				t.Fatalf("member config %+v", c.Members)
			}
		}},
		{"a repeat gets an ack for its own cookie and nothing else", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.deliver(m.introduce(t))
			gen := w.reg.Generation()
			w.reg.queue <- request(m.introduceNonce(t, intro.MAC{2}, intro.Nonce{9}))
			w.reg.Admit()
			if len(w.reg.pending) != 0 || len(w.sent) != 2 || w.reg.Generation() != gen {
				t.Fatalf("repeat: %d pending, %d sent", len(w.reg.pending), len(w.sent))
			}
			w.verifyAck(t, w.sent[1].b, m, intro.MAC{2}, intro.Nonce{9})
		}},
		{"the same member key with another delegation is ignored", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			m.d.NotAfter++
			w.ok(m.d.Sign(&m.poolBy, rand.Reader))
			w.deliver(m.introduce(t))
			if len(w.sent) != 1 || w.reg.entries[0].m.NotAfter != m.d.NotAfter-1 {
				t.Fatal("a second delegation of a standing member key was answered")
			}
		}},
		{"a forged member signature", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			b := m.introduce(t)
			b[len(b)-1] ^= 1
			w.deliver(b)
			if w.has(m) || len(w.sent) != 0 {
				t.Fatal("accepted without the member's signature")
			}
		}},
		{"a forged pool signature", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			m.poolBy = key("p2")
			m.d.Signature = must(m.poolBy.Sign(rand.Reader, m.d.AppendSigned(nil)))
			w.deliver(m.introduce(t))
			if w.has(m) || len(w.sent) != 0 {
				t.Fatal("accepted without the pool's signature")
			}
		}},
		{"expiry removes the member", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			gen := w.reg.Generation()
			w.now += 3599
			if w.reg.Generation() != gen || !w.has(m) {
				t.Fatal("removed before its time")
			}
			w.now++
			if w.reg.Generation() == gen || w.has(m) {
				t.Fatal("an expired member stayed")
			}
		}},
		{"retiring the pool removes its members", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m, other := w.delegate("p1", "m1", 1, 3600), w.delegate("p2", "m3", 3, 3600)
			w.join(m)
			w.join(other)
			w.retire("p1")
			w.attach()
			if w.has(m) || !w.has(other) {
				t.Fatal("retire")
			}
		}},
		{"a pool retired in the state goes even while the table still links it", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			v := w.view()
			w.retire("p1")
			v.State = w.s
			w.reg.Attach(v)
			if !v.Table.PoolLinked(w.fid("p1"), v.Self) || w.has(m) {
				t.Fatal("a retired pool's member stayed")
			}
		}},
		{"unlinking removes the pool's members", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			w.retract("allow1")
			w.attach()
			if w.has(m) {
				t.Fatal("an unlinked pool's member stayed")
			}
		}},
		{"a new chain removes the members", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			w.reg.Attach(newWorld(t, "writ-next", Config{}).view())
			if w.has(m) {
				t.Fatal("a member of the old chain stayed")
			}
		}},
		{"enrolling the member's key removes it", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m9", 1, 3600)
			w.join(m)
			w.enroll("m9", "t1/srv")
			w.attach()
			if w.has(m) {
				t.Fatal("a member whose key became a node's stayed")
			}
		}},
		{"staleness clears the registry", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			w.reg.Clear()
			if w.has(m) || len(w.reg.Members()) != 0 {
				t.Fatal("a stale node kept a member")
			}
			w.deliver(m.introduce(t))
			if w.has(m) {
				t.Fatal("a stale node accepted")
			}
			w.attach()
			w.deliver(m.introduce(t))
			if !w.has(m) {
				t.Fatal("not accepted once fresh again")
			}
		}},
		{"a verification finished after staleness is dropped", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.reg.queue <- request(m.introduce(t))
			w.reg.Admit()
			w.reg.Clear()
			w.attach()
			select {
			case <-w.reg.Ready():
			case <-time.After(5 * time.Second):
				t.Fatal("no result")
			}
			w.reg.Admit()
			if w.has(m) {
				t.Fatal("accepted across staleness")
			}
		}},
		{"the state is checked again before a verified member joins", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.reg.queue <- request(m.introduce(t))
			w.reg.Admit()
			w.retire("p1")
			w.attach()
			w.settle()
			if w.has(m) || len(w.sent) != 0 {
				t.Fatal("joined after its pool was retired")
			}
		}},
		{"a rebuild drops an expired member", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			w.now += 3600
			if c := w.attach(); w.has(m) || len(c.Members) != 0 {
				t.Fatal("a rebuild kept an expired member")
			}
			if !slices.Equal(w.log, []string{"expired"}) {
				t.Fatalf("a rebuild at the NotAfter logged %q", w.log)
			}
		}},
		{"a rebuild logs a member that expired and was revoked as expired", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			w.retire("p1")
			w.now += 3600
			if c := w.attach(); w.has(m) || len(c.Members) != 0 {
				t.Fatal("a rebuild kept an expired member of a retired pool")
			}
			if !slices.Equal(w.log, []string{"expired"}) {
				t.Fatalf("a rebuild of an expired and revoked member logged %q", w.log)
			}
		}},
		{"a rebuild drops a revoked member that has not expired", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			w.retire("p1")
			w.now += 3599
			if c := w.attach(); w.has(m) || len(c.Members) != 0 {
				t.Fatal("a rebuild kept a member of a retired pool")
			}
			if !slices.Equal(w.log, []string{"revoked"}) {
				t.Fatalf("a rebuild before the NotAfter logged %q", w.log)
			}
		}},
		{"the node's limit counts members being verified", Config{MaxMembers: 1, Deny: 16, Queue: 4, Idle: 5 * time.Minute}, func(t *testing.T, w *world) {
			w.attach()
			a, b := w.delegate("p1", "m1", 1, 3600), w.delegate("p2", "m3", 3, 3600)
			w.reg.queue <- request(a.introduce(t))
			w.reg.queue <- request(b.introduce(t))
			w.reg.Admit()
			if len(w.reg.pending) != 1 {
				t.Fatalf("%d verified at once", len(w.reg.pending))
			}
			w.settle()
			if len(w.reg.entries) != 1 {
				t.Fatalf("%d members on a node of one", len(w.reg.entries))
			}
		}},
		{"limits count members being verified", Config{}, func(t *testing.T, w *world) {
			w.attach()
			a, b := w.delegate("p2", "m3", 3, 3600), w.delegate("p2", "m4", 4, 3600)
			w.reg.queue <- request(a.introduce(t))
			w.reg.queue <- request(b.introduce(t))
			w.reg.Admit()
			if len(w.reg.pending) != 1 {
				t.Fatalf("%d verified at once", len(w.reg.pending))
			}
			w.settle()
			if len(w.reg.entries) != 1 {
				t.Fatalf("%d members of a pool of one", len(w.reg.entries))
			}
		}},
		{"a leave removes the member until its delegation ends", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m, other := w.delegate("p1", "m1", 1, 3600), w.delegate("p1", "m2", 2, 3600)
			w.join(m)
			w.join(other)
			w.deliver(m.leave(t))
			if w.has(m) || !w.has(other) {
				t.Fatal("leave")
			}
			w.deliver(m.introduce(t))
			if w.has(m) {
				t.Fatal("a member that left joined again")
			}
			w.now += 3600
			if r := w.reason(m); r != expired {
				t.Fatalf("after its delegation: %d", r)
			}
		}},
		{"a leave signed by another key is ignored", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			forged := w.delegate("p1", "m2", 2, 3600).leave(t)
			id := m.id()
			copy(forged[intro.MagicSize:], id[:])
			w.deliver(forged)
			if !w.has(m) || len(w.reg.left) != 0 {
				t.Fatal("a forged leave removed a member")
			}
		}},
		{"a leave that cannot be remembered keeps the member", Config{MaxMembers: 2, Deny: 1, Queue: 4, Idle: 5 * time.Minute}, func(t *testing.T, w *world) {
			w.attach()
			a := w.delegate("p1", "m1", 1, 3600)
			w.join(a)
			w.deliver(a.leave(t))
			b := w.delegate("p1", "m2", 2, 7200)
			w.join(b)
			w.deliver(b.leave(t))
			if !w.has(b) || len(w.reg.left) != 1 {
				t.Fatal("a member left without a deny entry")
			}
			w.now += 3600
			w.deliver(b.leave(t))
			if w.has(b) {
				t.Fatal("expired deny entries were not purged")
			}
		}},
		{"more leaves than members stay denied for their delegations", Config{MaxMembers: 2, Deny: 32, Queue: 4, Idle: 5 * time.Minute}, func(t *testing.T, w *world) {
			w.attach()
			var gone []*member
			for i := range 6 {
				m := w.delegate("p1", "m"+string(rune('a'+i)), byte(10+i), 3600)
				w.join(m)
				w.deliver(m.leave(t))
				gone = append(gone, m)
			}
			for _, m := range gone {
				if w.deliver(m.introduce(t)); w.has(m) {
					t.Fatalf("%x rejoined after leaving", m.id())
				}
			}
			if len(w.reg.left) != 6 {
				t.Fatalf("%d deny entries", len(w.reg.left))
			}
			w.now += 3600
			w.reg.Generation()
			if len(w.reg.left) != 0 {
				t.Fatal("expired deny entries outlived a tick")
			}
		}},
		{"the node answers only while some pool in force is linked to it", Config{}, func(t *testing.T, w *world) {
			last := func(want bool) {
				t.Helper()
				if w.toggles[len(w.toggles)-1] != want {
					t.Fatalf("answering %v, want %v", !want, want)
				}
			}
			w.attach()
			w.retract("allow1")
			w.attach()
			last(true)
			v := w.view()
			w.retire("p2")
			w.reg.Attach(v)
			last(false)
			w.attach()
			w.allow("A", "a", "allow3", "t1/ci", op.Tag{Path: path("t1/srv")})
			w.attach()
			last(true)
			w.reg.Clear()
			last(false)
			w.attach()
			last(true)
			w.self = "lap"
			w.attach()
			if want := []bool{true, false, true, false, true, false}; !slices.Equal(slices.Compact(w.toggles), want) {
				t.Fatalf("toggles %v, want %v", w.toggles, want)
			}
		}},
		{"an idle member is removed, an active one stays", Config{}, func(t *testing.T, w *world) {
			w.attach()
			idle, active := w.delegate("p1", "m1", 1, 3600), w.delegate("p1", "m2", 2, 3600)
			w.join(idle)
			w.join(active)
			w.wall = w.wall.Add(4 * time.Minute)
			w.acts = []Activity{{WireGuard: active.d.WireGuard, Last: w.wall}}
			w.wall = w.wall.Add(time.Minute)
			w.reg.Admit()
			if w.has(idle) || !w.has(active) || len(w.reg.left) != 0 {
				t.Fatal("idle")
			}
			w.deliver(idle.introduce(t))
			if !w.has(idle) {
				t.Fatal("an idle member could not return")
			}
		}},
		{"a member the tunnel refuses is dropped", Config{}, func(t *testing.T, w *world) {
			w.attach()
			m := w.delegate("p1", "m1", 1, 3600)
			w.join(m)
			gen := w.reg.Generation()
			w.reg.Drop(nil)
			if w.reg.Generation() != gen {
				t.Fatal("nothing refused changed the registry")
			}
			w.reg.Drop([]dataplane.Member{w.reg.entries[0].m})
			if w.has(m) || w.reg.Generation() == gen {
				t.Fatal("refused")
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.run(t, newWorld(t, "writ-test", c.cfg))
		})
	}
}

func TestQueueBound(t *testing.T) {
	w := newWorld(t, "writ-test", Config{MaxMembers: 8, Deny: 16, Queue: 2, Idle: 5 * time.Minute})
	w.attach()
	a, b := w.delegate("p1", "m1", 1, 3600), w.delegate("p2", "m3", 3, 3600)
	var held atomic.Int32
	held.Store(2)
	ra, rb := request(a.introduce(t)), request(b.introduce(t))
	ra.Held, rb.Held = &held, &held
	w.reg.queue <- ra
	w.reg.queue <- rb
	select {
	case w.reg.queue <- request(a.introduce(t)):
		t.Fatal("the queue grew past its bound")
	default:
	}
	w.settle()
	if len(w.reg.entries) != 2 || held.Load() != 0 {
		t.Fatalf("queued members not accepted or their source's share not released: %d held", held.Load())
	}
}

func TestNewRefuses(t *testing.T) {
	k := key("n")
	ok := Deps{Now: time.Now, Wall: time.Now, Node: &k, Send: func(netip.AddrPort, []byte) {}, Activity: func(d []Activity) []Activity { return d },
		Receive: func(bool) {}, Log: slog.New(slog.DiscardHandler)}
	cfg := Config{MaxMembers: 1, Deny: 1, Queue: 1, Idle: time.Minute}
	if _, err := New(cfg, ok); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]Config{"no members": {Deny: 1, Queue: 1, Idle: time.Minute}, "no deny entries": {MaxMembers: 1, Queue: 1, Idle: time.Minute},
		"no queue": {MaxMembers: 1, Deny: 1, Idle: time.Minute}, "no idle": {MaxMembers: 1, Deny: 1, Queue: 1}} {
		if _, err := New(c, ok); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := ok
	bad.Node = nil
	if _, err := New(cfg, bad); !errors.Is(err, ErrConfig) {
		t.Fatal("no node key")
	}
}
