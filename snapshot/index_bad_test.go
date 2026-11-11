package snapshot

import (
	"errors"
	"slices"
	"testing"

	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/sig"
)

func reenc(t testing.TB, tx []byte, edit func(o *op.Op)) []byte {
	t.Helper()
	var e op.Envelope
	lim := op.Limits{MaxList: 256, MaxPathDepth: 8}
	if err := e.Decode(tx, &lim); err != nil {
		t.Fatal(err)
	}
	o := e.Op
	edit(&o)
	root := e.RootSigs()
	if !o.Author.IsRoot() {
		root = nil
	} else if len(root) == 0 {
		root = []op.RootSig{{Index: 0, Sig: &sig.Signature{}}}
	}
	sigs := slices.Clone(e.Sigs())
	for len(sigs) < o.Roles() {
		sigs = append(sigs, &sig.Signature{})
	}
	return op.AppendEnvelope(nil, &o, root, sigs[:o.Roles()])
}

func (in *snapInput) clone() *snapInput {
	c := *in
	c.control = slices.Clone(in.control)
	c.regens = slices.Clone(in.regens)
	c.entries = slices.Clone(in.entries)
	return &c
}

func TestIndexRefuses(t *testing.T) {
	revoked := opgen.Run(must1(opgen.ByName("sRevoked")))
	rotated := opgen.Run(must1(opgen.ByName("sRootRotated")))
	adopt := opgen.Run(must1(opgen.ByName("sAdopt")))
	rotatedA := opgen.NewNet()
	rotatedA.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	rotatedA.Hon(opgen.Root, opgen.PK("rootKeys"))
	extended := opgen.Run(must1(opgen.ByName("sExtended")))
	stranger := opgen.NewEd25519("stranger")
	regened := regenNet(t)
	for _, tc := range []struct {
		name string
		n    *opgen.Net
		edit func(in *snapInput, n *opgen.Net)
		want error
	}{
		{"garbage tx", revoked, func(in *snapInput, n *opgen.Net) { in.entries[2].Tx = []byte{0x83, 0x01} }, ErrOpDecode},
		{"other chain", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[2].Tx = reenc(t, in.entries[2].Tx, func(o *op.Op) { o.ChainID = []byte("writ-other") })
		}, ErrOpChain},
		{"the original chain after a Regenesis", regened, func(in *snapInput, n *opgen.Net) {
			in.entries[1].Tx = reenc(t, in.entries[1].Tx, func(o *op.Op) { o.ChainID = opgen.GenesisChainID() })
		}, ErrOpChain},
		{"NotAfter before the block", revoked, func(in *snapInput, n *opgen.Net) {
			e := &in.entries[2]
			e.Tx = reenc(t, e.Tx, func(o *op.Op) { o.NotAfter = e.Time - 1 })
		}, ErrOpNotAfter},
		{"NotAfter beyond the window", revoked, func(in *snapInput, n *opgen.Net) {
			e := &in.entries[2]
			e.Tx = reenc(t, e.Tx, func(o *op.Op) { o.NotAfter = e.Time + n.S.Params().NotAfterWindow + 1 })
		}, ErrOpNotAfter},
		{"RootKeys in a page", rotated, func(in *snapInput, n *opgen.Net) {
			in.entries, in.control = in.control, nil
		}, ErrOpKind},
		{"Grant in the control part", revoked, func(in *snapInput, n *opgen.Net) {
			in.control = append(in.control, in.entries[len(in.entries)-1])
			in.entries = in.entries[:len(in.entries)-1]
		}, ErrOpKind},
		{"unknown author", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[2].Tx = reenc(t, in.entries[2].Tx, func(o *op.Op) { o.Author = stranger.ID })
		}, ErrOpAuthor},
		{"node key authors an Assert", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[4].Tx = reenc(t, in.entries[4].Tx, func(o *op.Op) { o.Author, o.HasEra = n.Keys.Get("n1").ID, false })
		}, ErrOpAuthor},
		{"root key as an author", rotated, func(in *snapInput, n *opgen.Net) {
			in.control[0].Tx = reenc(t, in.control[0].Tx, func(o *op.Op) { o.Author = n.Keys.Get("r1").ID })
		}, ErrOpAuthor},
		{"root key authors a Grant", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[1].Tx = reenc(t, in.entries[1].Tx, func(o *op.Op) { o.Author, o.HasEra = n.Keys.Get("r1").ID, false })
		}, ErrOpAuthor},
		{"RootKeys by a subject", rotatedA, func(in *snapInput, n *opgen.Net) {
			in.control[0].Tx = reenc(t, in.control[0].Tx, func(o *op.Op) { o.Author = n.Keys.Get("A1").ID })
		}, ErrOpAuthor},
		{"carried twice", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries = slices.Insert(in.entries, 3, in.entries[2])
		}, ErrOpCounter},
		{"counter down", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[3].Tx = reenc(t, in.entries[3].Tx, func(o *op.Op) { o.Counter = 1 })
		}, ErrOpCounter},
		{"root counter down", adopt, func(in *snapInput, n *opgen.Net) {
			in.entries[1].Tx = reenc(t, in.entries[1].Tx, func(o *op.Op) { o.Counter = 1 })
		}, ErrOpCounter},
		{"revoke carried twice", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries = append(in.entries, in.entries[5])
		}, ErrOpDuplicate},
		{"root revoke carried twice", adopt, func(in *snapInput, n *opgen.Net) {
			in.entries = slices.Insert(in.entries, 4, in.entries[3])
		}, ErrOpDuplicate},
		{"unknown era of the author", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[2].Tx = reenc(t, in.entries[2].Tx, func(o *op.Op) { o.Era.Counter = 99 })
		}, ErrOpRef},
		{"Grant without its era", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[1].Tx = reenc(t, in.entries[1].Tx, func(o *op.Op) { o.Counter = 7 })
		}, ErrOpRef},
		{"Enroll without its node", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[2].Tx = reenc(t, in.entries[2].Tx, func(o *op.Op) { o.Counter = 1 })
			in.entries[3].Tx = reenc(t, in.entries[3].Tx, func(o *op.Op) { o.Counter = 9 })
		}, ErrOpRef},
		{"Assert as an Enroll", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[4].Tx = reenc(t, in.entries[4].Tx, func(o *op.Op) {
				o.Kind, o.Body.Enroll = op.KindEnroll, op.Enroll{Node: stranger.Pub, WireGuard: [32]byte{1}, Name: []byte("x"), Tags: noPaths(t), Owner: op.Owner{Area: mustPath("t1")}}
			})
		}, ErrOpRef},
		{"unknown extended era", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[5].Tx = reenc(t, in.entries[5].Tx, func(o *op.Op) { o.Body.RevokeEra.Era.Counter = 99 })
		}, ErrOpRef},
		{"unknown era extended", extended, func(in *snapInput, n *opgen.Net) {
			in.entries[2].Tx = reenc(t, in.entries[2].Tx, func(o *op.Op) { o.Body.Extend.Era.Counter = 99 })
		}, ErrOpRef},
		{"revoked subject unknown", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[5].Tx = reenc(t, in.entries[5].Tx, func(o *op.Op) {
				o.Kind, o.Body.RevokeSubject = op.KindRevokeSubject, op.RevokeSubject{Subject: stranger.ID}
				o.HasEra = false
			})
		}, ErrOpRef},
		{"adopted era unknown", adopt, func(in *snapInput, n *opgen.Net) {
			in.entries[4].Tx = reenc(t, in.entries[4].Tx, func(o *op.Op) {
				o.Body.Adopt.Eras = must1(op.NewEraRefs(op.EraRef{Author: stranger.ID, Counter: 1}))
			})
		}, ErrOpRef},
		{"Grant to a node key", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[1].Tx = reenc(t, in.entries[1].Tx, func(o *op.Op) { o.Body.Grant.Subject = n.Keys.Get("n1").Pub })
		}, ErrOpRef},
		{"RevokeSubject of a node key", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[5].Tx = reenc(t, in.entries[5].Tx, func(o *op.Op) {
				o.Kind, o.Body.RevokeSubject = op.KindRevokeSubject, op.RevokeSubject{Subject: n.Keys.Get("n1").ID}
				o.HasEra = false
			})
		}, ErrOpRef},
		{"Enroll introduces another node's key", revoked, func(in *snapInput, n *opgen.Net) {
			in.entries[2].Tx = reenc(t, in.entries[2].Tx, func(o *op.Op) { o.Body.Enroll.Node = n.Keys.Get("n2").Pub })
			in.entries = slices.Delete(in.entries, 3, 4)
		}, ErrOpKey},
		{"RootKeys reintroduces the genesis key", rotated, func(in *snapInput, n *opgen.Net) {
			in.control[0].Tx = reenc(t, in.control[0].Tx, func(o *op.Op) {
				o.Body.RootKeys.Keys = must1(op.NewPubKeys(n.Keys.Get("r1").Pub))
			})
		}, ErrOpKey},
		{"Grant introduces a subject twice", adopt, func(in *snapInput, n *opgen.Net) {
			in.entries[1].Tx = reenc(t, in.entries[1].Tx, func(o *op.Op) { o.Body.Grant.Subject = n.Keys.Get("A1").Pub })
		}, ErrOpKey},
		{"RootKeys under a minority threshold", rotated, func(in *snapInput, n *opgen.Net) {
			in.control[0].Tx = reenc(t, in.control[0].Tx, func(o *op.Op) {
				o.Body.RootKeys.Keys = must1(op.NewPubKeys(n.Keys.Get("r2").Pub, stranger.Pub))
			})
		}, ErrTimeline},
		{"RootKeys dropped", rotated, func(in *snapInput, n *opgen.Net) { in.control = nil }, ErrControlEnd},
		{"genesis document garbage", revoked, func(in *snapInput, n *opgen.Net) { in.doc = []byte("{}") }, ErrGenesisDoc},
		{"genesis root outside the state", revoked, func(in *snapInput, n *opgen.Net) {
			in.doc = genesisDoc(t, opgen.GenesisChainID(), n.S.Params(), []op.PubKey{stranger.Pub}, 1,
				[]op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: n.Keys.Get("f1").Pub}})
		}, ErrGenesisDoc},
		{"genesis of another chain", revoked, func(in *snapInput, n *opgen.Net) {
			in.doc = genesisDoc(t, []byte("writ-other"), n.S.Params(), []op.PubKey{n.Keys.Get("r1").Pub}, 1,
				[]op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: n.Keys.Get("f1").Pub}})
		}, ErrOpChain},
	} {
		in := netInput(t, tc.n).clone()
		tc.edit(in, tc.n)
		p := DefaultParams()
		f, err := in.file(t, tc.n.S, &p)
		if err != nil {
			t.Fatalf("%s: file: %v", tc.name, err)
		}
		var ix Index
		err = ix.Build(tc.n.S, &f, &p)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
		var oe *OpError
		if errors.Is(tc.want, ErrOpDecode) && !errors.As(err, &oe) {
			t.Errorf("%s: not an operation error", tc.name)
		}
	}
}

func TestIndexReplaceNotNode(t *testing.T) {
	p := DefaultParams()
	pool := func(key string) opgen.P {
		q := opgen.PEnroll(0, "", key)
		q.K = "pool"
		return q
	}
	base := func(t testing.TB) *opgen.Net {
		return netOf(t, func(n *opgen.Net) {
			n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 8, 10))
			n.Hon("A", opgen.PEnroll(0, "", "n1"))
			for _, k := range []string{"p1", "p2", "p3"} {
				n.Hon("A", pool(k))
			}
			for range 3 {
				n.Hon("A", opgen.PAllow(0, "t1", "t1"))
			}
			applied(t, n)
		})
	}
	of := func(s opgen.Signed) op.FactRef { return op.FactRef{Author: s.Author, Counter: s.Counter} }
	for _, c := range []struct {
		name   string
		target func(t testing.TB, fx *forged) op.FactRef
	}{
		{"the first pool, at a node's place in its own table", func(t testing.TB, fx *forged) op.FactRef { return of(fx.full.Ops[2]) }},
		{"a pool past the nodes", func(t testing.TB, fx *forged) op.FactRef { return of(fx.full.Ops[4]) }},
		{"an Allow past the nodes", func(t testing.TB, fx *forged) op.FactRef { return of(fx.full.Ops[7]) }},
		{"a tag on a node", func(t testing.TB, fx *forged) op.FactRef {
			tx := fx.craft("A", fx.era(0), op.KindAssert, func(b *op.Body) {
				b.Assert.Fact = op.Fact{Kind: op.FactTag, Node: of(fx.full.Ops[1]), Tag: opgen.Path("t1", "x")}
			})
			fx.forceTx(tx, true)
			o := decodeTx(t, tx).Op
			return op.FactRef{Author: o.Author, Counter: o.Counter}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := base(t)
			fx := newForged(t, n, nil)
			old := c.target(t, fx)
			fx.forceTx(fx.craft("A", fx.era(0), op.KindEnroll, enrollBody("n9", "t1", func(e *op.Enroll) {
				e.HasReplace, e.Replace = true, op.Replace{Node: old, Transfer: true}
			}), nodeKey("n9"), n.Keys.Get("n1")), true)
			b, tr, err := fx.snapshot(&p)
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("panic: %v", r)
				}
			}()
			if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrOpRef) {
				t.Errorf("%v, want %v", err, ErrOpRef)
			}
		})
	}
}

func regenNet(t *testing.T) *opgen.Net {
	n := opgen.NewNet()
	n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	n.Hon(opgen.Root, opgen.PK("regen"))
	n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 10))
	if !n.Ops[1].Applied() || !n.Ops[2].Applied() {
		t.Fatal("regenesis refused")
	}
	return n
}

func TestIndexRegenesisRefuses(t *testing.T) {
	n := regenNet(t)
	r1 := n.Keys.Get("r1")
	for _, tc := range []struct {
		name string
		edit func(r *regen.Record)
		want error
	}{
		{"valid", func(r *regen.Record) {}, nil},
		{"unsigned", func(r *regen.Record) { r.RootSigs = nil }, ErrTimeline},
		{"genesis before the last operation", func(r *regen.Record) { r.GenesisTime = opgen.Start - 1 }, ErrTimeline},
		{"a known key as a new anchor", func(r *regen.Record) {
			r.Anchors = must1(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{2}, Freshness: n.Keys.Get("f1").Pub}))
		}, ErrTimeline},
	} {
		in := netInput(t, n).clone()
		rec := *in.regens[0].Record
		tc.edit(&rec)
		if tc.name != "unsigned" {
			rec.RootSigs = []regen.RootSig{{Index: 0, Sig: r1.Sign(rec.Message())}}
		}
		in.regens[0].Record = &rec
		p := DefaultParams()
		f, err := in.file(t, n.S, &p)
		if err != nil {
			t.Fatalf("%s: file: %v", tc.name, err)
		}
		var ix Index
		if err := ix.Build(n.S, &f, &p); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

func must1[T any](v T, err any) T {
	switch e := err.(type) {
	case error:
		if e != nil {
			panic(e)
		}
	case bool:
		if !e {
			panic("missing")
		}
	}
	return v
}

func noPaths(t testing.TB) op.Paths {
	return must1(op.NewPaths())
}

func mustPath(s string) op.Path {
	return opgen.Path(s)
}
