package fold

import (
	"errors"
	"maps"
	"math"
	"testing"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/nodes"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func (n *net) pool(author, era, key, area string, limit uint32, tags ...string) error {
	n.t.Helper()
	ps := make([]op.Path, len(tags))
	for i, t := range tags {
		ps[i] = path(t)
	}
	err := n.send(call{author: author, era: era, kind: op.KindPool, sign: []string{key}, body: func(b *op.Body) {
		b.Pool = op.Pool{Key: n.pub(key), Tags: must(op.NewPaths(ps...)), Owner: path(area), MemberLimit: limit}
	}})
	if err == nil {
		a, cnt := n.lastRef(author)
		n.facts[key] = op.FactRef{Author: a, Counter: cnt}
		for i, t := range tags {
			n.facts[key+"#"+t] = op.FactRef{Author: a, Counter: cnt, Index: uint32(i + 1)}
		}
	}
	return err
}

func (n *net) retire(author, era, holder string) error {
	return n.send(call{author: author, era: era, kind: op.KindRetire, body: func(b *op.Body) {
		b.Retire = op.Retire{Node: n.facts[holder]}
	}})
}

func (n *net) route(author, era, holder string) error {
	return n.send(call{author: author, era: era, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactRoute, Node: n.facts[holder],
			Prefixes: must(op.NewPrefixes(op.Prefix{Addr: [16]byte{10}, Size: 4, Bits: 8}))}}
	}})
}

func (n *net) usedNodes(era string) uint32 {
	e, _ := n.s.EraByRef(n.eras[era])
	return n.s.Usage(e, n.now).Nodes
}

func (n *net) flows() map[flowKey]bool {
	return tableFlowsAt(n.s, n.now)
}

func (n *net) checkDerived() {
	n.t.Helper()
	n.s.Commit()
	if err := n.s.CheckDerived(n.now); err != nil {
		n.t.Fatal(err)
	}
}

func poolNet(t *testing.T) *net {
	n := newNet(t)
	n.strict = true
	n.admin("A", "a", "t1", 2, 6)
	n.okErr(n.enroll("A", "a", "n1", "t1", "t1"))
	n.okErr(n.pool("A", "a", "p3", "t1", 1, "t1"))
	n.okErr(n.assertAllow("A", "a", "t1", "t1"))
	return n
}

func poolPersonalNet(t *testing.T) *net {
	n := newNet(t)
	n.strict = true
	n.admin("A", "a", "t1", 2, 6)
	n.okErr(n.grant("A", "a", "U", "u", ownT1(), 1, term(5)))
	n.okErr(n.enroll("U", "u", "phone", "", "t1"))
	n.okErr(n.allowToUser("U", "u", "t1"))
	n.okErr(n.pool("A", "a", "p5", "t1", 1, "t1"))
	return n
}

func (n *net) wantFlows(pairs ...[2]string) {
	n.t.Helper()
	want := map[[2]state.FID]bool{}
	for _, p := range pairs {
		want[[2]state.FID{n.fid(p[0]), n.fid(p[1])}] = true
	}
	got := map[[2]state.FID]bool{}
	for k := range n.flows() {
		got[[2]state.FID{k.src, k.dst}] = true
	}
	if !maps.Equal(got, want) {
		n.t.Fatalf("flows %v, want %v", got, want)
	}
}

func (n *net) noPoolFlows(pool string) {
	n.t.Helper()
	p := n.fid(pool)
	for k := range n.flows() {
		if k.src == p || k.dst == p {
			n.t.Fatalf("%v involves pool %s", k, pool)
		}
	}
}

func (n *net) allowToUser(author, era, src string) error {
	return n.send(call{author: author, era: era, kind: op.KindAssert, body: func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path(src)},
			Destination: op.Tag{Kind: op.UserTag, Subject: n.id(author)},
			Ports:       must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	}})
}

func TestPoolModelTraces(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(t *testing.T)
	}{
		{"poolTest", func(t *testing.T) {
			n := poolNet(t)
			if !n.inForce("p3") || !n.inForce("p3#t1") || !n.inForce("n1") {
				t.Fatal("the pool, its tag and the node must be in force")
			}
			n.wantFlows([2]string{"p3", "n1"})
			if n.usedNodes("a") != 2 {
				t.Fatalf("%d nodes used", n.usedNodes("a"))
			}
			n.checkDerived()
		}},
		{"poolLimitTest", func(t *testing.T) {
			n := poolNet(t)
			if err := n.pool("A", "a", "p6", "t1", 1); err != ErrLimit {
				t.Fatalf("got %v", err)
			}
		}},
		{"poolRightTest", func(t *testing.T) {
			n := newNet(t)
			n.admin("A", "a", "t1", 2, 6)
			n.okErr(n.grant("A", "a", "U", "u", enrT1(), 1, term(5)))
			n.fail(call{author: "U", era: "u", kind: op.KindPool, sign: []string{"p"}, body: func(b *op.Body) {
				b.Pool = op.Pool{Key: n.pub("p"), Tags: must(op.NewPaths()), Owner: path("t1"), MemberLimit: 1}
			}}, ErrRight)
		}},
		{"retirePoolTest", func(t *testing.T) {
			n := poolNet(t)
			n.okErr(n.retire("A", "a", "p3"))
			if n.inForce("p3") || n.s.Fact(n.fid("p3#t1")).GoneAt == 0 || !n.s.Key(n.s.Pool(n.fid("p3")).Key).Dead {
				t.Fatal("Retire takes the pool down with its tags and its key")
			}
			if len(n.flows()) != 0 || n.usedNodes("a") != 1 {
				t.Fatal("a retired pool releases its member limit")
			}
			n.checkDerived()
		}},
		{"poolPersonalTest", func(t *testing.T) {
			n := poolPersonalNet(t)
			n.noPoolFlows("p5")
			n.checkDerived()
		}},
		{"poolAllowLaterTest", func(t *testing.T) {
			n := poolPersonalNet(t)
			n.okErr(n.allowToUser("U", "u", "t1"))
			n.noPoolFlows("p5")
		}},
	} {
		t.Run(c.name, c.run)
	}
}

func TestPoolRights(t *testing.T) {
	poolOnly := func() op.Caps { return caps("t1", op.ActPool, op.ActRule) }
	for _, c := range []struct {
		name string
		run  func(n *net) error
		want error
	}{
		{"root has no era", func(n *net) error { return n.pool("root", "", "p", "t1", 1) }, ErrRight},
		{"outside the area", func(n *net) error { return n.pool("A", "a", "p", "t2", 1) }, ErrRight},
		{"tag outside the area", func(n *net) error { return n.pool("A", "a", "p", "t1", 1, "t2") }, ErrRight},
		{"enroll is not pool", func(n *net) error { return n.pool("E", "e", "p", "t1", 1) }, ErrRight},
		{"pool right", func(n *net) error { return n.pool("P", "p", "p", "t1", 1, "t1") }, nil},
		{"pool key taken by a node", func(n *net) error { return n.pool("A", "a", "n1", "t1", 1) }, ErrTaken},
		{"pool key taken by a subject", func(n *net) error { return n.pool("A", "a", "E", "t1", 1) }, ErrTaken},
		{"pool key introduced twice", func(n *net) error {
			n.okErr(n.pool("A", "a", "p", "t1", 1))
			return n.pool("A", "a", "p", "t1", 1)
		}, ErrTaken},
		{"member limit over the era", func(n *net) error { return n.pool("A", "a", "p", "t1", 3) }, ErrLimit},
		{"member limit fits", func(n *net) error { return n.pool("A", "a", "p", "t1", 2) }, nil},
		{"member limit wraps", func(n *net) error { return n.pool("A", "a", "p", "t1", math.MaxUint32) }, ErrLimit},
		{"member limit over the issuer", func(n *net) error {
			n.okErr(n.pool("A", "a", "p", "t1", 2))
			return n.pool("P", "p", "q", "t1", 1)
		}, ErrLimit},
		{"tag on a pool by enroll", func(n *net) error {
			n.okErr(n.pool("A", "a", "p", "t1", 1))
			return n.assertTag("E", "e", "p", "t1")
		}, ErrRight},
		{"tag on a pool by pool", func(n *net) error {
			n.okErr(n.pool("A", "a", "p", "t1", 1))
			return n.assertTag("P", "p", "p", "t1")
		}, nil},
		{"tag on a node by pool", func(n *net) error { return n.assertTag("P", "p", "n1", "t1") }, ErrRight},
		{"route on a pool", func(n *net) error {
			n.okErr(n.pool("A", "a", "p", "t1", 1))
			return n.route("A", "a", "p")
		}, ErrState},
		{"retract a pool", func(n *net) error {
			n.okErr(n.pool("A", "a", "p", "t1", 1))
			return n.retract("A", "a", "p")
		}, ErrState},
		{"retract a tag on a pool", func(n *net) error {
			n.okErr(n.pool("A", "a", "p", "t1", 1, "t1"))
			return n.retract("A", "a", "p#t1")
		}, nil},
		{"tag on a retired pool", func(n *net) error {
			n.okErr(n.pool("A", "a", "p", "t1", 1))
			n.okErr(n.retire("A", "a", "p"))
			return n.assertTag("A", "a", "p", "t1")
		}, ErrState},
		{"pool key acts", func(n *net) error {
			n.okErr(n.pool("A", "a", "p", "t1", 1))
			return n.send(call{author: "p", kind: op.KindAssert, body: func(b *op.Body) {
				b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactTag, Node: n.facts["n1"], Tag: path("t1")}}
			}})
		}, ErrAuthor},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newNet(t)
			n.strict = true
			n.admin("A", "a", "t1", 3, 6)
			n.okErr(n.grant("A", "a", "E", "e", enrT1(), 1, term(5)))
			n.okErr(n.grant("A", "a", "P", "p", poolOnly(), 1, term(5)))
			n.okErr(n.enroll("A", "a", "n1", "t1"))
			if err := c.run(n); err != c.want {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			n.checkDerived()
		})
	}
}

func TestPoolMemberLimit(t *testing.T) {
	n := newNet(t)
	n.strict = true
	n.admin("A", "a", "t1", 3, 6)
	n.okErr(n.pool("A", "a", "p", "t1", 2))
	if n.usedNodes("a") != 2 {
		t.Fatalf("a pool counts its member limit: %d", n.usedNodes("a"))
	}
	n.okErr(n.enroll("A", "a", "n1", "t1"))
	if err := n.enroll("A", "a", "n2", "t1"); err != ErrLimit {
		t.Fatalf("a node over the limit with a pool: %v", err)
	}
	n.okErr(n.retire("A", "a", "p"))
	n.okErr(n.enroll("A", "a", "n3", "t1"))
	if n.usedNodes("a") != 2 {
		t.Fatalf("after Retire: %d", n.usedNodes("a"))
	}
	n.checkDerived()
}

func TestPoolRetire(t *testing.T) {
	member := func() op.Caps { return caps("t1", op.ActPool, op.ActRule) }
	for _, c := range []struct {
		name, author, era string
		want              error
	}{
		{"by its key", "p", "", nil},
		{"by its key under an era", "p", "u", ErrAuthor},
		{"by another pool's key", "q", "", ErrRight},
		{"by the subject of its basis", "U", "u", nil},
		{"by the subject without an era", "U", "", ErrRight},
		{"by the issuer", "A", "a", nil},
		{"by the root", "root", "", nil},
		{"by another admin", "B", "b", ErrRight},
		{"by another admin without an era", "B", "", ErrRight},
		{"by a node key", "n1", "", ErrRight},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := newNet(t)
			n.strict = true
			n.admin("A", "a", "t1", 3, 6)
			n.admin("B", "b", "t1", 3, 6)
			n.okErr(n.grant("A", "a", "U", "u", member(), 2, term(5)))
			n.okErr(n.pool("U", "u", "p", "t1", 1, "t1"))
			n.okErr(n.pool("B", "b", "q", "t1", 1))
			n.okErr(n.enroll("B", "b", "n1", "t1"))
			if err := n.retire(c.author, c.era, "p"); err != c.want {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			gone := n.s.Fact(n.fid("p")).GoneAt != 0
			if gone != (c.want == nil) || n.s.Fact(n.fid("p#t1")).GoneAt != 0 != gone {
				t.Fatal("Retire takes the pool and its tags down together, or nothing")
			}
			if c.want == nil {
				if err := n.retire("root", "", "p"); err != ErrState {
					t.Fatalf("a retired pool retired again: %v", err)
				}
			}
			n.checkDerived()
		})
	}
}

func TestPoolKeyEndsWithThePool(t *testing.T) {
	n := newNet(t)
	n.admin("A", "a", "t1", 2, 6)
	n.okErr(n.pool("A", "a", "p", "t1", 1))
	n.okErr(n.revokeEra("root", "", "a"))
	k := n.s.Pool(n.fid("p")).Key
	if !n.s.KeyUsable(k, n.now) || n.inForce("p") || !n.s.FactOrphan(n.fid("p"), n.now) {
		t.Fatal("an orphan pool is out of force and its key may still retire it")
	}
	n.tick(2)
	if n.s.KeyUsable(k, n.now) || n.s.FactOrphan(n.fid("p"), n.now) {
		t.Fatal("past the orphan window the pool is removed and its key is unusable")
	}
	if err := n.retire("p", "", "p"); err != ErrAuthor {
		t.Fatalf("a removed pool's key retired it: %v", err)
	}
}

func TestPoolAdopt(t *testing.T) {
	setup := func(t *testing.T) *net {
		n := newNet(t)
		n.strict = true
		n.admin("A", "a", "t1", 3, 6)
		n.okErr(n.pool("A", "a", "p", "t1", 2, "t1"))
		n.okErr(n.revokeEra("root", "", "a"))
		return n
	}
	t.Run("over the limit", func(t *testing.T) {
		n := setup(t)
		n.admin("B", "b", "t1", 1, 6)
		if err := n.adopt("B", "b", nil, []string{"p"}); err != ErrLimit {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("without the pool right", func(t *testing.T) {
		n := setup(t)
		n.okErr(n.grant("root", "", "C", "c", caps("t1", op.ActGrant, op.ActEnroll, op.ActRule), 3, term(6)))
		if err := n.adopt("C", "c", nil, []string{"p"}); err != ErrRight {
			t.Fatalf("got %v", err)
		}
		if err := n.adopt("C", "c", nil, []string{"p#t1"}); err != ErrRight {
			t.Fatalf("tag on a pool adopted by enroll: %v", err)
		}
	})
	t.Run("with the right and the limit", func(t *testing.T) {
		n := setup(t)
		n.admin("B", "b", "t1", 3, 6)
		n.okErr(n.adopt("B", "b", nil, []string{"p", "p#t1"}))
		if !n.inForce("p") || !n.inForce("p#t1") || n.usedNodes("b") != 2 {
			t.Fatal("an adopted pool is in force and counts its member limit")
		}
		n.checkDerived()
	})
	t.Run("era with a pool over the limit", func(t *testing.T) {
		n := newNet(t)
		n.admin("A", "a", "t1", 3, 3)
		n.okErr(n.grant("A", "a", "U", "u", caps("t1", op.ActPool), 2, term(6)))
		n.okErr(n.pool("U", "u", "p", "t1", 2))
		n.tick(3)
		n.admin("B", "b", "t1", 2, 9)
		n.okErr(n.enroll("B", "b", "n", "t1"))
		if err := n.adopt("B", "b", []string{"u"}, nil); err != ErrLimit {
			t.Fatalf("got %v", err)
		}
		n.admin("C", "c", "t1", 2, 9)
		n.okErr(n.adopt("C", "c", []string{"u"}, nil))
		if !n.inForce("p") || n.usedNodes("c") != 2 {
			t.Fatal("an era adopted with its pool")
		}
		n.checkDerived()
	})
}

func TestPoolSnapshot(t *testing.T) {
	n := poolPersonalNet(t)
	n.admin("B", "b", "t1", 2, 6)
	n.okErr(n.pool("B", "b", "p", "t1", 2, "t1"))
	n.okErr(n.retire("B", "b", "p"))
	n.okErr(n.assertTag("B", "b", "p5", "t1"))
	want := n.s.Commit()
	for log := range uint8(4) {
		r := restore(t, n.s, log)
		if r.AppHash() != want {
			t.Fatalf("chunks of %d: the restored AppHash differs", 1<<log)
		}
		if err := r.CheckDerived(n.now); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"p5", "p"} {
			p := n.fid(name)
			if r.Fact(p).Kind != state.FactPool || r.Pool(p).Key != n.s.Pool(p).Key || r.Pool(p).MemberLimit != n.s.Pool(p).MemberLimit ||
				!r.PoolArea(p).Equal(path("t1")) || r.Key(r.Pool(p).Key).Dead != n.s.Key(n.s.Pool(p).Key).Dead {
				t.Fatalf("the restored pool %s differs", name)
			}
		}
		if !r.FactInForce(n.fid("p5#t1"), n.now) || r.FactInForce(n.fid("p#t1"), n.now) || r.Usage(n.eid("b"), n.now) != n.s.Usage(n.eid("b"), n.now) {
			t.Fatal("the restored tags on pools or limits differ")
		}
	}
}

func poolAccessNet(t *testing.T) *net {
	n := newNet(t)
	n.strict = true
	n.admin("A", "a", "t1", 8, 6)
	n.okErr(n.grant("A", "a", "U", "u", caps("t1", op.ActEnrollOwn, op.ActRule, op.ActPool), 3, term(5)))
	n.okErr(n.enroll("A", "a", "n1", "t1", "t1"))
	n.admin("B", "b", "t2", 4, 6)
	n.okErr(n.enroll("B", "b", "n2", "t2", "t2"))
	n.okErr(n.enroll("U", "u", "phone", "", "t1"))
	return n
}

func TestPoolAccess(t *testing.T) {
	for _, c := range []struct {
		name  string
		run   func(n *net)
		flows [][2]string
	}{
		{"a pool is a source", func(n *net) {
			n.okErr(n.pool("A", "a", "p", "t1", 1, "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
		}, [][2]string{{"n1", "n2"}, {"phone", "n2"}, {"p", "n2"}}},
		{"a pool is never a destination", func(n *net) {
			n.okErr(n.pool("B", "b", "p", "t2", 1, "t2"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
		}, [][2]string{{"n1", "n2"}, {"phone", "n2"}}},
		{"a pool on both ends reaches only nodes", func(n *net) {
			n.okErr(n.pool("B", "b", "p", "t2", 1, "t2"))
			n.okErr(n.assertAllow("B", "b", "t2", "t2"))
		}, [][2]string{{"p", "n2"}}},
		{"no flow from a pool to a personal device by the owner's Allow", func(n *net) {
			n.okErr(n.pool("A", "a", "p", "t1", 1, "t1"))
			n.okErr(n.allowToUser("U", "u", "t1"))
		}, [][2]string{{"n1", "phone"}}},
		{"a pool tagged after the owner's Allow", func(n *net) {
			n.okErr(n.allowToUser("U", "u", "t1"))
			n.okErr(n.pool("A", "a", "p", "t1", 1))
			n.okErr(n.assertTag("A", "a", "p", "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
		}, [][2]string{{"n1", "phone"}, {"n1", "n2"}, {"phone", "n2"}, {"p", "n2"}}},
		{"a pool of the device owner", func(n *net) {
			n.okErr(n.pool("U", "u", "p", "t1", 1, "t1"))
			n.okErr(n.allowToUser("U", "u", "t1"))
		}, [][2]string{{"n1", "phone"}}},
		{"a retired pool", func(n *net) {
			n.okErr(n.pool("A", "a", "p", "t1", 1, "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
			n.okErr(n.retire("A", "a", "p"))
		}, [][2]string{{"n1", "n2"}, {"phone", "n2"}}},
		{"a pool tag retracted", func(n *net) {
			n.okErr(n.pool("A", "a", "p", "t1", 1, "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
			n.okErr(n.retract("A", "a", "p#t1"))
		}, [][2]string{{"n1", "n2"}, {"phone", "n2"}}},
		{"an orphaned pool", func(n *net) {
			n.okErr(n.grant("A", "a", "S", "s", caps("t1", op.ActPool), 1, term(5)))
			n.okErr(n.pool("S", "s", "p", "t1", 1, "t1"))
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
			n.okErr(n.revokeEra("A", "a", "s"))
		}, [][2]string{{"n1", "n2"}, {"phone", "n2"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := poolAccessNet(t)
			c.run(n)
			n.wantFlows(c.flows...)
			tb := access.NewBuilder().Build(n.s, n.now)
			p := n.fid("p")
			for _, name := range []string{"n1", "n2", "phone"} {
				node := n.fid(name)
				_, flow := n.flowPairs()[[2]state.FID{p, node}]
				if tb.PoolLinked(p, node) != flow || tb.Permitted(p, node, op.ProtoTCP, 22) != flow ||
					tb.Permitted(p, node, op.ProtoTCP, 23) || tb.Linked(p, node) || tb.PoolLinked(node, p) ||
					tb.Permitted(node, p, op.ProtoTCP, 22) {
					t.Fatalf("%s: pool queries disagree with the flows (%v)", name, flow)
				}
			}
			if tb.InForce(p) || len(tb.Rules(p)) != 0 {
				t.Fatal("a pool is in force as a node or has rules")
			}
			if _, err := dataplane.Build(n.s, tb, p, nil); !errors.Is(err, dataplane.ErrNotInForce) {
				t.Fatalf("a pool built a data plane: %v", err)
			}
			for _, name := range []string{"n1", "n2", "phone"} {
				c, err := dataplane.Build(n.s, tb, n.fid(name), nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, peer := range c.Peers {
					if peer.Node == p {
						t.Fatalf("%s has the pool as a peer", name)
					}
				}
				if names := dns.Build(n.s, c, 5); names.Len() != len(c.Peers)+1 {
					t.Fatalf("%s: %d names for %d peers", name, names.Len(), len(c.Peers))
				}
			}
			inForce := n.s.HolderInForce(p, tb.Time())
			if mc, err := dataplane.BuildMember(n.s, tb, p, []byte("member"), [32]byte{1}); inForce != (err == nil) {
				t.Fatalf("member plan of a pool in force %v: %v", inForce, err)
			} else if err == nil && dns.Build(n.s, mc, 5).Len() != len(mc.Peers) {
				t.Fatalf("a member has %d names for %d peers", dns.Build(n.s, mc, 5).Len(), len(mc.Peers))
			}
			dir := nodes.Build(n.s, tb, nil)
			if id := n.id("p"); dir.Len() != 3 {
				t.Fatalf("directory of %d", dir.Len())
			} else if _, ok := dir.Lookup(&id); ok {
				t.Fatal("a pool in the node directory")
			} else if pl, ok := dir.Pool(&id); ok != inForce || ok && pl.Fact != p {
				t.Fatalf("pool in force %v, in the pool directory %v", inForce, ok)
			}
			for _, name := range []string{"n1", "n2", "phone"} {
				id := n.id(name)
				if nd, ok := dir.Lookup(&id); !ok || nd.Personal != n.s.Node(n.fid(name)).Personal {
					t.Fatalf("%s: personal not carried", name)
				} else if _, ok := dir.Pool(&id); ok {
					t.Fatalf("%s in the pool directory", name)
				}
			}
			n.checkDerived()
		})
	}
}

func (n *net) flowPairs() map[[2]state.FID]struct{} {
	out := map[[2]state.FID]struct{}{}
	for k := range n.flows() {
		out[[2]state.FID{k.src, k.dst}] = struct{}{}
	}
	return out
}

func TestPoolValidUntil(t *testing.T) {
	for _, c := range []struct {
		name string
		pool func(n *net)
	}{
		{"tag with the pool", func(n *net) { n.okErr(n.pool("S", "s", "p", "t1", 1, "t1")) }},
		{"tag of a longer era", func(n *net) {
			n.okErr(n.pool("S", "s", "p", "t1", 1))
			n.okErr(n.assertTag("A", "a", "p", "t1"))
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := poolAccessNet(t)
			b := access.NewBuilder()
			before := b.Build(n.s, n.now).ValidUntil()
			n.okErr(n.grant("A", "a", "S", "s", caps("t1", op.ActPool), 1, term(2)))
			c.pool(n)
			if got := b.Build(n.s, n.now).ValidUntil(); got != before {
				t.Fatalf("a pool without flows moved the table deadline: %d, was %d", got, before)
			}
			n.okErr(n.allowToUser("U", "u", "t1"))
			if got := b.Build(n.s, n.now).ValidUntil(); got != before {
				t.Fatalf("a pool kept from a personal device moved the table deadline: %d, was %d", got, before)
			}
			n.okErr(n.assertAllow("B", "b", "t1", "t2"))
			if got, death := b.Build(n.s, n.now).ValidUntil(), n.s.Death(n.eid("s")); got != death || death >= before {
				t.Fatalf("a pool with flows: deadline %d, the pool's era dies at %d, was %d", got, death, before)
			}
			n.now = n.s.Death(n.eid("s"))
			n.wantFlows([2]string{"n1", "phone"}, [2]string{"n1", "n2"}, [2]string{"phone", "n2"})
		})
	}
}
