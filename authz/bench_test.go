package authz

import (
	"testing"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type hot struct {
	h     *holders
	node  state.FID
	tag   op.Fact
	allow op.Fact
	route op.Prefixes
	tags  op.Paths
}

func newHot(tb testing.TB) *hot {
	h := newHolders(tb)
	lan, err := op.NewPrefixes(prefix(4, 24, 192, 168, 1), prefix(16, 48, 0x20, 0x01, 0x0d, 0xb8))
	if err != nil {
		tb.Fatal(err)
	}
	return &hot{
		h:     h,
		node:  h.area,
		tag:   op.Fact{Kind: op.FactTag, Node: h.ref(h.area), Tag: path(tb, "corp", "dev", "web")},
		allow: op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.PathTag, Path: h.lab}, Destination: op.Tag{Kind: op.PathTag, Path: h.dev}, Prefixes: lan},
		route: lan,
		tags:  paths(tb, path(tb, "corp", "a"), path(tb, "corp", "dev", "b"), path(tb, "corp", "c")),
	}
}

func (x *hot) all() bool {
	h := x.h
	a := h.as(h.alice, h.top)
	return h.r.FactRight(a, &x.tag, x.node) == OK && h.r.FactRight(a, &x.allow, state.NoFact) == OK &&
		h.r.EnrollArea(a, h.dev, x.tags) && h.r.Fits(h.child, now, Need{Nodes: 1, Facts: 1}) &&
		h.r.AdoptFact(a, h.device) == OK && !ReservedRoute(x.route, [6]byte{0xfd, 1, 2, 3, 4, 5})
}

func TestNoAllocs(t *testing.T) {
	x := newHot(t)
	if !x.all() {
		t.Fatal("the hot path denies")
	}
	if n := testing.AllocsPerRun(100, func() { x.all() }); n != 0 {
		t.Fatalf("%v allocations", n)
	}
}

func BenchmarkFactRightTag(b *testing.B) {
	x := newHot(b)
	a := x.h.as(x.h.alice, x.h.top)
	b.ReportAllocs()
	for b.Loop() {
		if x.h.r.FactRight(a, &x.tag, x.node) != OK {
			b.Fatal("denied")
		}
	}
}

func BenchmarkFactRightAllow(b *testing.B) {
	x := newHot(b)
	a := x.h.as(x.h.alice, x.h.top)
	b.ReportAllocs()
	for b.Loop() {
		if x.h.r.FactRight(a, &x.allow, state.NoFact) != OK {
			b.Fatal("denied")
		}
	}
}

func BenchmarkCoversAll(b *testing.B) {
	x := newHot(b)
	b.ReportAllocs()
	for b.Loop() {
		if !x.h.r.Caps(x.h.top).CoversAll(op.ActEnroll, x.h.dev, x.tags) {
			b.Fatal("denied")
		}
	}
}

func BenchmarkCapsReload(b *testing.B) {
	x := newHot(b)
	one, two := x.h.s.EraCaps(x.h.top), x.h.s.EraCaps(x.h.child)
	var c Caps
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		if i&1 == 0 {
			c.Load(one)
		} else {
			c.Load(two)
		}
	}
}

func BenchmarkFits(b *testing.B) {
	x := newHot(b)
	b.ReportAllocs()
	for b.Loop() {
		if !x.h.r.Fits(x.h.child, now, Need{Nodes: 1, Facts: 1}) {
			b.Fatal("denied")
		}
	}
}

func BenchmarkReservedRoute(b *testing.B) {
	x := newHot(b)
	b.ReportAllocs()
	for b.Loop() {
		if ReservedRoute(x.route, [6]byte{0xfd, 1, 2, 3, 4, 5}) {
			b.Fatal("reserved")
		}
	}
}
