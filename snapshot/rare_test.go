package snapshot

import (
	"errors"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

func rareArea(path ...string) op.Area {
	return must1(op.NewArea(op.AreaItem{Path: opgen.Path(path...), Subtree: true}))
}

func keyOfID(st *state.State, id op.KeyID) (state.KID, error) {
	k, ok := st.KeyByID(id)
	if !ok {
		return state.NoKey, ErrOpRef
	}
	return k, nil
}

func TestVerifyHonestRare(t *testing.T) {
	p := DefaultParams()
	wide := append(opgen.Admin("t1"), opgen.Cap{Act: "route", Area: "t1"})
	n := netOf(t, func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", wide, 8, 40))
		n.Hon("A", opgen.PEnroll(0, "", "n1"))
		applied(t, n)
	})
	fx := newForged(t, n, nil)
	fresh := opgen.NewNet()
	chain := fold.NewReplica(fresh.S, fold.Ed25519P256{}, opgen.Start)
	for _, s := range n.Ops {
		errs := []error{nil}
		if _, err := chain.Replay([][]byte{s.Tx}, opgen.At(s.Time), errs); err != nil || errs[0] != nil {
			t.Fatalf("replay: %v %v", err, errs[0])
		}
	}
	fx.st = fresh.S
	apply := func(name string, tx []byte) {
		t.Helper()
		errs := []error{nil}
		if _, err := chain.Replay([][]byte{tx}, fx.T, errs); err != nil {
			t.Fatal(err)
		}
		if errs[0] != nil {
			t.Fatalf("%s: fold refused: %v", name, errs[0])
		}
		fx.insert(Entry{Height: fx.H, Time: fx.T, Tx: tx})
		fx.next()
	}
	a := n.Keys.Get(n.SubjectKey("A"))
	n1 := op.FactRef{Author: n.Ops[1].Author, Counter: n.Ops[1].Counter}

	apply("own era", fx.craft(opgen.Root, state.NoEra, op.KindGrant, func(b *op.Body) {
		b.Grant = op.Grant{Subject: a.Pub, Caps: must1(op.NewCaps(op.Cap{Action: op.ActEnrollOwn, Area: rareArea("t1")},
			op.Cap{Action: op.ActRouteOwn})), NodeLimit: 4, DeviceLimit: 4, FactLimit: 40, Term: fx.T + 40*opgen.Unit}
	}, a))
	own, ok := fx.st.EraByRef(op.EraRef{Counter: fx.st.Control().RootCounter})
	if !ok {
		t.Fatal("no own era")
	}

	apply("enroll with tags and IPv4", fx.craft("A", 0, op.KindEnroll, enrollBody("n7", "t1", func(e *op.Enroll) {
		e.Tags = must1(op.NewPaths(opgen.Path("t1", "b"), opgen.Path("t1", "a")))
		e.HasIPv4, e.IPv4 = true, [4]byte{100, 64, 0, 7}
	}), nodeKey("n7")))

	pk := nodeKey("p7")
	apply("pool with tags", fx.craft("A", 0, op.KindPool, func(b *op.Body) {
		b.Pool = op.Pool{Key: pk.Pub, Tags: must1(op.NewPaths(opgen.Path("t1", "q"), opgen.Path("t1", "c"))), Owner: opgen.Path("t1"), MemberLimit: 2}
	}, pk))
	poolRef := op.FactRef{Author: a.ID, Counter: fx.st.Key(must1(keyOfID(fx.st, a.ID))).Counter}

	apply("tag on node", fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
		b.Assert.Fact = op.Fact{Kind: op.FactTag, Node: n1, Tag: opgen.Path("t1", "x")}
	}))
	apply("tag on pool", fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
		b.Assert.Fact = op.Fact{Kind: op.FactTag, Node: poolRef, Tag: opgen.Path("t1", "y")}
	}))
	apply("gateway allow with prefixes", fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
		b.Assert.Fact = op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.PathTag, Path: opgen.Path("t1")},
			Destination: op.Tag{Kind: op.PathTag, Path: opgen.Path("t1")},
			Ports:       must1(op.NewPortRanges(op.PortRange{Proto: op.ProtoUDP, Low: 53, High: 53}, op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})),
			Prefixes:    must1(op.NewPrefixes(op.Prefix{Size: 4, Bits: 16, Addr: [16]byte{10, 20}}, op.Prefix{Size: 4, Bits: 0}))}
	}))
	apply("route without DNS", fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
		b.Assert.Fact = op.Fact{Kind: op.FactRoute, Node: n1, Prefixes: must1(op.NewPrefixes(op.Prefix{Size: 4, Bits: 16, Addr: [16]byte{10, 30}}))}
	}))
	apply("route with v4+v6 DNS", fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
		b.Assert.Fact = op.Fact{Kind: op.FactRoute, Node: n1,
			Prefixes: must1(op.NewPrefixes(op.Prefix{Size: 4, Bits: 16, Addr: [16]byte{10, 31}}, op.Prefix{Size: 16, Bits: 32, Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8}})),
			DNS:      must1(op.NewAddresses(op.Address{Size: 16, Addr: [16]byte{0x20, 0x01, 0x0d, 0xb8, 15: 0x53}}, op.Address{Size: 4, Addr: [16]byte{10, 31, 0, 53}}))}
	}))
	apply("exit route with DNS", fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
		b.Assert.Fact = op.Fact{Kind: op.FactRoute, Node: n1, Prefixes: must1(op.NewPrefixes(op.Prefix{Size: 4, Bits: 0})),
			DNS: must1(op.NewAddresses(op.Address{Size: 4, Addr: [16]byte{1, 1, 1, 1}}))}
	}))
	apply("personal device with tag and IPv4", fx.craft("A", own, op.KindEnroll, enrollBody("d1", "t1", func(e *op.Enroll) {
		e.Owner = op.Owner{Personal: true, Subject: a.ID}
		e.Tags = must1(op.NewPaths(opgen.Path("t1", "p")))
		e.HasIPv4, e.IPv4 = true, [4]byte{100, 64, 0, 9}
	}), nodeKey("d1")))
	d1 := op.FactRef{Author: a.ID, Counter: fx.st.Key(must1(keyOfID(fx.st, a.ID))).Counter}
	apply("personal route with DNS", fx.craft("A", own, op.KindAssert, func(b *op.Body) {
		b.Assert.Fact = op.Fact{Kind: op.FactRoute, Node: d1, Prefixes: must1(op.NewPrefixes(op.Prefix{Size: 4, Bits: 16, Addr: [16]byte{10, 40}})),
			DNS: must1(op.NewAddresses(op.Address{Size: 4, Addr: [16]byte{10, 40, 0, 53}}))}
	}))
	apply("user allow with prefixes", fx.craft("A", own, op.KindAssert, func(b *op.Body) {
		b.Assert.Fact = op.Fact{Kind: op.FactAllow, Source: op.Tag{Kind: op.UserTag, Subject: a.ID}, Destination: op.Tag{Kind: op.UserTag, Subject: a.ID},
			Ports:    must1(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 443, High: 443})),
			Prefixes: must1(op.NewPrefixes(op.Prefix{Size: 4, Bits: 16, Addr: [16]byte{10, 40}}))}
	}))

	b, tr, err := fx.snapshot(&p)
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	res, err := Verify(b, &tr, &p)
	if err != nil {
		t.Fatalf("honest snapshot refused: %v", err)
	}
	if int(res.Report.CheckedFacts) != res.State.FactCount() {
		t.Fatalf("checked %d of %d facts", res.Report.CheckedFacts, res.State.FactCount())
	}
}

func TestVerifyRareRefused(t *testing.T) {
	p := DefaultParams()
	wide := append(opgen.Admin("t1"), opgen.Admin("t2")...)
	wide = append(wide, opgen.Cap{Act: "route", Area: "t1"})
	base := func() *forged {
		n := netOf(t, func(n *opgen.Net) {
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", wide, 3, 10))
			n.Hon("A", opgen.PEnroll(0, "", "n1"))
			applied(t, n)
		})
		return newForged(t, n, nil)
	}
	pre := op.Prefix{Size: 4, Bits: 24, Addr: [16]byte{10, 15, 12}}
	exit := op.Prefix{Size: 4, Bits: 0}
	d1 := op.Address{Size: 4, Addr: [16]byte{10, 15, 12, 100}}
	d2 := op.Address{Size: 4, Addr: [16]byte{10, 15, 12, 101}}
	route := func(fx *forged, ps op.Prefix, dns []op.Address) []byte {
		n := fx.full
		return fx.craft("A", 0, op.KindAssert, func(b *op.Body) {
			b.Assert.Fact = op.Fact{Kind: op.FactRoute, Node: op.FactRef{Author: n.Ops[1].Author, Counter: n.Ops[1].Counter}, Prefixes: must1(op.NewPrefixes(ps))}
			if len(dns) > 0 {
				b.Assert.Fact.DNS = must1(op.NewAddresses(dns...))
			}
		})
	}
	swapRoute := func(honest, alt []op.Address) func(t testing.TB) *forged {
		return func(t testing.TB) *forged {
			return swapCraft(t, base, func(fx *forged, v bool) []byte {
				dns := honest
				if v {
					dns = alt
				}
				tx := route(fx, pre, dns)
				fx.forceTx(tx, true)
				return tx
			})
		}
	}
	ghost := opgen.NewEd25519("ghost")
	for _, c := range []struct {
		name string
		make func(t testing.TB) *forged
		want error
	}{
		{"a route whose DNS differs from its record", swapRoute([]op.Address{d1}, []op.Address{d2}), ErrRecordOps},
		{"a route whose record has DNS its operation lacks", swapRoute(nil, []op.Address{d1}), ErrRecordOps},
		{"a route whose operation has DNS its record lacks", swapRoute([]op.Address{d1}, nil), ErrRecordOps},
		{"a route whose record has an extra DNS address", swapRoute([]op.Address{d1}, []op.Address{d1, d2}), ErrRecordOps},
		{"a route with DNS outside its prefixes", func(t testing.TB) *forged {
			fx := base()
			return fx.forceTx(route(fx, pre, []op.Address{{Size: 4, Addr: [16]byte{10, 15, 13, 1}}}), true)
		}, ErrOpRight},
		{"an exit route with a loopback DNS", func(t testing.TB) *forged {
			fx := base()
			return fx.forceTx(route(fx, exit, []op.Address{{Size: 4, Addr: [16]byte{127, 0, 0, 1}}}), true)
		}, ErrOpRight},
		{"a second tag of an Enroll not the one carried", func(t testing.TB) *forged {
			return swapCraft(t, base, func(fx *forged, v bool) []byte {
				second := "b"
				if v {
					second = "c"
				}
				tx := fx.craft("A", 0, op.KindEnroll, enrollBody("n7", "t1", func(e *op.Enroll) {
					e.Tags = must1(op.NewPaths(opgen.Path("t1", "a"), opgen.Path("t1", second)))
				}), nodeKey("n7"))
				fx.forceTx(tx, true)
				return tx
			})
		}, ErrRecordOps},
		{"a subject's label not the one its Grant gives", func(t testing.TB) *forged {
			return swapCraft(t, func() *forged { return newForged(t, scenario(t, "sNet"), nil) }, func(fx *forged, v bool) []byte {
				label := "ghost"
				if v {
					label = "other"
				}
				tx := fx.craft(opgen.Root, state.NoEra, op.KindGrant, grantBody(ghost, label, opgen.Admin("t1"), 2, fx.T+9*opgen.Unit), ghost)
				fx.forceTx(tx, true)
				return tx
			})
		}, ErrRecordOps},
	} {
		fx := c.make(t)
		b, tr, err := fx.snapshot(&p)
		if err != nil {
			t.Errorf("%s: build: %v", c.name, err)
			continue
		}
		if _, err := Verify(b, &tr, &p); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}
