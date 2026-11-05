package snapshot

import (
	"errors"
	"slices"
	"testing"

	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func (s *snap) entries(t testing.TB, p *Params) []Entry {
	t.Helper()
	var out []Entry
	var r PageReader
	r.Reset(p, s.file.Manifest.Bounds())
	for _, page := range s.file.Pages() {
		if err := r.Open(page); err != nil {
			t.Fatal(err)
		}
		for e, ok := r.Next(); ok; e, ok = r.Next() {
			out = append(out, e)
		}
	}
	if r.Err() != nil {
		t.Fatal(r.Err())
	}
	return out
}

func (s *snap) withOps(t testing.TB, p *Params, edit func(es []Entry) []Entry) ([]byte, Trust) {
	t.Helper()
	es := edit(slices.Clone(s.entries(t, p)))
	w := NewPageWriter(p, s.file.Manifest.Bounds())
	for _, e := range es {
		if err := w.Add(e); err != nil {
			t.Fatalf("page: %v", err)
		}
	}
	g, err := NewFileV2(s.file.Manifest.Head, s.file.Meta, s.file.Chunks(), s.file.Control, w.Pages(), p)
	if err != nil {
		t.Fatalf("reseal: %v", err)
	}
	tr := s.trust
	tr.ManifestHash = g.Manifest.Hash()
	return g.Append(nil), tr
}

func signedBy(o *op.Op, root []*opgen.Key, keys ...*opgen.Key) []byte {
	msg := op.AppendSigned(nil, o)
	var rs []op.RootSig
	for i, k := range root {
		if k != nil {
			s := k.Sign(msg)
			rs = append(rs, op.RootSig{Index: uint8(i), Sig: &s})
		}
	}
	var sigs []*sig.Signature
	for _, k := range keys {
		s := k.Sign(msg)
		sigs = append(sigs, &s)
	}
	return op.AppendEnvelope(nil, o, rs, sigs)
}

func decodeTx(t testing.TB, tx []byte) op.Envelope {
	t.Helper()
	var e op.Envelope
	lim := op.Limits{MaxList: 256, MaxPathDepth: 8}
	if err := e.Decode(tx, &lim); err != nil {
		t.Fatal(err)
	}
	return e
}

func sigBytes(e *op.Envelope) []*sig.Signature {
	out := make([]*sig.Signature, len(e.Sigs()))
	for i, s := range e.Sigs() {
		c := *s
		out[i] = &c
	}
	return out
}

func withSigs(t testing.TB, tx []byte, edit func(sigs []*sig.Signature) []*sig.Signature) []byte {
	t.Helper()
	e := decodeTx(t, tx)
	o := e.Op
	return op.AppendEnvelope(nil, &o, e.RootSigs(), edit(sigBytes(&e)))
}

func kindAt(t testing.TB, es []Entry, kind op.Kind, nth int) int {
	t.Helper()
	for i := range es {
		if e := decodeTx(t, es[i].Tx); e.Op.Kind == kind {
			if nth == 0 {
				return i
			}
			nth--
		}
	}
	t.Fatalf("no operation of kind %d", kind)
	return 0
}

type sigNet struct {
	n      *opgen.Net
	oldA   *opgen.Key
	uEra   state.EID
	snap   *snap
	retire *snap
}

func newSigNet(t testing.TB, p *Params) *sigNet {
	t.Helper()
	sn := &sigNet{n: opgen.NewNet()}
	n := sn.n
	n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 3, 10))
	n.Hon("A", opgen.PGrant(0, "U", opgen.Admin("t1"), 1, 8))
	n.Hon("A", opgen.PEnroll(0, "", "n1"))
	sn.oldA = n.Keys.Get(n.SubjectKey("A"))
	n.Hon("A", opgen.PK("rotate"))
	n.Hon("A", opgen.PX("retire", 0, 2))
	n.Tick()
	for i := range n.Ops {
		if !n.Ops[i].Applied() {
			t.Fatalf("op %d refused: %v", i, n.Ops[i].Err)
		}
	}
	sn.uEra = 1
	sn.snap = honestSnap(t, netBuildInput(t, n), p)
	return sn
}

func (sn *sigNet) at(t testing.TB, h uint64) (uint64, uint64) {
	return h, sn.snap.file.Manifest.Time
}

func (sn *sigNet) revokeEra(by *opgen.Key, e state.EID, tm uint64) []byte {
	o := op.Op{ChainID: sn.n.S.ChainID(), Author: by.ID, NotAfter: tm, Kind: op.KindRevokeEra}
	o.Body.RevokeEra = op.RevokeEra{Era: opgen.EraRefOf(sn.n.S, e)}
	return signedBy(&o, nil, by)
}

func TestVerifySignatures(t *testing.T) {
	p := DefaultParams()
	sn := newSigNet(t, &p)
	base := sn.snap
	H, TH := base.file.Manifest.Height, base.file.Manifest.Time
	full, oldRoots := fullCtlNet(t)
	ctl := honestSnap(t, full.after(), &p)
	stranger := opgen.NewEd25519("stranger")
	nodeKey := sn.n.Keys.Get("n1")
	type tc struct {
		name string
		make func() ([]byte, Trust)
		want error
	}
	cases := []tc{
		{"author signature by another key", func() ([]byte, Trust) {
			return base.withOps(t, &p, func(es []Entry) []Entry {
				i := kindAt(t, es, op.KindGrant, 1)
				e := decodeTx(t, es[i].Tx)
				es[i].Tx = withSigs(t, es[i].Tx, func(s []*sig.Signature) []*sig.Signature {
					x := stranger.Sign(op.AppendSigned(nil, &e.Op))
					s[0] = &x
					return s
				})
				return es
			})
		}, ErrOpSignature},
		{"co-signature by another key", func() ([]byte, Trust) {
			return base.withOps(t, &p, func(es []Entry) []Entry {
				i := kindAt(t, es, op.KindGrant, 1)
				es[i].Tx = withSigs(t, es[i].Tx, func(s []*sig.Signature) []*sig.Signature {
					s[1][7] ^= 1
					return s
				})
				return es
			})
		}, ErrOpSignature},
		{"short signature list", func() ([]byte, Trust) {
			return base.withOps(t, &p, func(es []Entry) []Entry {
				i := kindAt(t, es, op.KindGrant, 1)
				es[i].Tx = withSigs(t, es[i].Tx, func(s []*sig.Signature) []*sig.Signature { return s[:1] })
				return es
			})
		}, ErrOpDecode},
		{"extra signature", func() ([]byte, Trust) {
			return base.withOps(t, &p, func(es []Entry) []Entry {
				i := kindAt(t, es, op.KindGrant, 1)
				es[i].Tx = withSigs(t, es[i].Tx, func(s []*sig.Signature) []*sig.Signature { return append(s, s[0]) })
				return es
			})
		}, ErrOpDecode},
		{"the rotated-out key after its Rotate", func() ([]byte, Trust) {
			return base.withOps(t, &p, func(es []Entry) []Entry {
				return append(es, Entry{Height: H, Time: TH, Tx: sn.revokeEra(sn.oldA, sn.uEra, TH)})
			})
		}, ErrOpSigner},
		{"a key before the Grant that introduces it", func() ([]byte, Trust) {
			return base.withOps(t, &p, func(es []Entry) []Entry {
				u := sn.n.Keys.Get(sn.n.SubjectKey("U"))
				first := es[0]
				forged := Entry{Height: first.Height, Time: first.Time, Tx: sn.revokeEra(u, 0, first.Time)}
				return append([]Entry{forged}, es...)
			})
		}, ErrOpSigner},
		{"a dead node key", func() ([]byte, Trust) {
			return base.withOps(t, &p, func(es []Entry) []Entry {
				o := op.Op{ChainID: sn.n.S.ChainID(), Author: nodeKey.ID, Counter: 1, NotAfter: TH, Kind: op.KindRetire}
				o.Body.Retire = op.Retire{Node: op.FactRef{Author: sn.oldA.ID, Counter: 2}}
				return append(es, Entry{Height: H, Time: TH, Tx: signedBy(&o, nil, nodeKey)})
			})
		}, ErrOpSigner},
		{"a root operation below the threshold", func() ([]byte, Trust) {
			return ctl.withOps(t, &p, func(es []Entry) []Entry {
				i := len(es) - 1
				e := decodeTx(t, es[i].Tx)
				o := e.Op
				es[i].Tx = signedBy(&o, full.roots[:1], opgen.NewEd25519("ctl/c"))
				return es
			})
		}, ErrOpSigner},
		{"a root signature outside the root set", func() ([]byte, Trust) {
			return ctl.withOps(t, &p, func(es []Entry) []Entry {
				i := len(es) - 1
				e := decodeTx(t, es[i].Tx)
				o := e.Op
				es[i].Tx = signedBy(&o, []*opgen.Key{full.roots[0], nil, nil, nil, nil, full.roots[1]}, opgen.NewEd25519("ctl/c"))
				return es
			})
		}, ErrOpSigner},
		{"a root operation by the replaced root set", func() ([]byte, Trust) {
			return ctl.withOps(t, &p, func(es []Entry) []Entry {
				i := len(es) - 1
				e := decodeTx(t, es[i].Tx)
				o := e.Op
				es[i].Tx = signedBy(&o, oldRoots[:2], opgen.NewEd25519("ctl/c"))
				return es
			})
		}, ErrOpSignature},
		{"a root operation by the old root before its RootKeys", func() ([]byte, Trust) {
			return ctl.withOps(t, &p, func(es []Entry) []Entry {
				e := decodeTx(t, es[0].Tx)
				o := e.Op
				es[0].Tx = signedBy(&o, full.roots[:2], opgen.NewEd25519("ctl/a"))
				return es
			})
		}, ErrOpSignature},
	}
	for _, c := range cases {
		b, tr := c.make()
		for _, threads := range []int{1, 4} {
			q := p
			q.VerifyThreads, q.BatchSize = threads, 2
			_, err := Verify(b, &tr, &q)
			if !errors.Is(err, c.want) {
				t.Errorf("%s, %d threads: %v, want %v", c.name, threads, err, c.want)
			}
		}
	}
	if _, err := Verify(base.b, &base.trust, &p); err != nil {
		t.Fatal(err)
	}
}

func TestVerifySignatureInBatch(t *testing.T) {
	p := DefaultParams()
	s := honestSnap(t, loadBuildInput(t, opgen.Growth, 500, 5000), &p)
	es := s.entries(t, &p)
	bad := []int{len(es) / 2, len(es)/2 + 300, len(es) / 3}
	b, tr := s.withOps(t, &p, func(es []Entry) []Entry {
		for _, i := range bad {
			es[i].Tx = withSigs(t, es[i].Tx, func(s []*sig.Signature) []*sig.Signature {
				s[0][9] ^= 0x10
				return s
			})
		}
		return es
	})
	var want string
	for _, threads := range []int{1, 2, 4} {
		for _, batch := range []int{1, 7, 256} {
			q := p
			q.VerifyThreads, q.BatchSize = threads, batch
			_, err := Verify(b, &tr, &q)
			var oe *OpError
			if !errors.As(err, &oe) || !errors.Is(err, ErrOpSignature) {
				t.Fatalf("%d threads, batch %d: %v", threads, batch, err)
			}
			if oe.Height != es[len(es)/3].Height {
				t.Fatalf("%d threads, batch %d: the first bad signature in log order is at height %d, reported %d",
					threads, batch, es[len(es)/3].Height, oe.Height)
			}
			if want == "" {
				want = err.Error()
			} else if err.Error() != want {
				t.Fatalf("%d threads, batch %d: %v, want %v", threads, batch, err, want)
			}
		}
	}
}

func TestVerifyThreadsAgree(t *testing.T) {
	ins := []*Input{netBuildInput(t, regenScenario(t))}
	full, _ := fullCtlNet(t)
	ins = append(ins, full.after())
	for _, sc := range opgen.Scenarios {
		if n := opgen.Run(sc); n.Ops[0].K != "regen" {
			ins = append(ins, netBuildInput(t, n))
		}
	}
	for _, mode := range []opgen.Mode{opgen.Growth, opgen.Churn} {
		ins = append(ins, loadBuildInput(t, mode, 500, 5000))
	}
	p := DefaultParams()
	for k, in := range ins {
		s := honestSnap(t, in, &p)
		var want Report
		for i, threads := range []int{1, 4} {
			q := p
			q.VerifyThreads, q.BatchSize = threads, 64
			r, err := Verify(s.b, &s.trust, &q)
			if err != nil {
				t.Fatalf("input %d, %d threads: %v", k, threads, err)
			}
			got := r.Report
			got.SigTime, got.Time = 0, 0
			if i == 0 {
				want = got
			} else if got != want {
				t.Fatalf("input %d: %+v with 4 threads, %+v with 1", k, got, want)
			}
			if got.PageSigs == 0 && got.Ops > got.ControlOps {
				t.Fatalf("input %d: no page signatures checked", k)
			}
		}
	}
}

func TestVerifySigsReuse(t *testing.T) {
	p := DefaultParams()
	for _, threads := range []int{1, 4} {
		q := p
		q.VerifyThreads = threads
		s := honestSnap(t, loadBuildInput(t, opgen.Churn, 500, 5000), &q)
		v, err := NewVerifier(&q)
		if err != nil {
			t.Fatal(err)
		}
		r, err := v.Verify(s.b, &s.trust)
		if err != nil {
			t.Fatal(err)
		}
		batches := float64((r.Report.PageSigs + q.BatchSize - 1) / q.BatchSize)
		allocs := testing.AllocsPerRun(3, func() {
			if _, err := v.pageSigs(r.State); err != nil {
				t.Fatal(err)
			}
		})
		p256 := 0
		for _, it := range v.sigs.items {
			if it.alg == sig.P256 {
				p256++
			}
		}
		t.Logf("%d threads: %v allocations per pass B over %v batches and %d P-256 signatures", threads, allocs, batches, p256)
		if allocs > batches*libAllocsPerBatch+float64(p256)*libAllocsPerP256+float64(threads-1) {
			t.Fatalf("%d threads: %v allocations per pass B over %v batches", threads, allocs, batches)
		}
	}
}

const (
	libAllocsPerBatch = 7
	libAllocsPerP256  = 14 + 10
)

func forkNets(t testing.TB, common func(n *opgen.Net), last func(n *opgen.Net)) (real, fork *opgen.Net) {
	t.Helper()
	real, fork = opgen.NewNet(), opgen.NewNet()
	common(real)
	common(fork)
	last(real)
	for _, n := range []*opgen.Net{real, fork} {
		for i := range n.Ops {
			if !n.Ops[i].Applied() {
				t.Fatalf("op %d refused: %v", i, n.Ops[i].Err)
			}
		}
	}
	return real, fork
}

func TestVerifyDeadByCarriedOps(t *testing.T) {
	p := DefaultParams()
	nodeReal, nodeFork := forkNets(t, func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
		n.Hon("A", opgen.PEnroll(0, "", "n1"))
	}, func(n *opgen.Net) { n.Hon("A", opgen.PX("retire", 0, 1)) })
	revokeU := opgen.PX("revokeSubj", opgen.NoEra, 0)
	revokeU.Subj = "U"
	subjReal, subjFork := forkNets(t, func(n *opgen.Net) {
		n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
		n.Hon("A", opgen.PGrant(0, "U", opgen.Admin("t1"), 1, 8))
	}, func(n *opgen.Net) { n.Hon(opgen.Root, revokeU) })
	uKey := subjReal.Keys.Get(subjReal.SubjectKey("U"))
	uRevoke := func(n *opgen.Net, tm uint64) []byte {
		o := op.Op{ChainID: n.S.ChainID(), Author: uKey.ID, NotAfter: tm, Kind: op.KindRevokeEra}
		o.Body.RevokeEra = op.RevokeEra{Era: opgen.EraRefOf(n.S, 1)}
		return signedBy(&o, nil, uKey)
	}
	for _, c := range []struct {
		name string
		make func() ([]byte, Trust)
	}{
		{"a node key after a carried Retire the state hides", func() ([]byte, Trust) {
			s := honestSnap(t, netBuildInput(t, nodeFork), &p)
			H, TH := s.file.Manifest.Height, s.file.Manifest.Time
			n1 := nodeFork.Keys.Get("n1")
			o := op.Op{ChainID: nodeFork.S.ChainID(), Author: n1.ID, Counter: 1, NotAfter: TH, Kind: op.KindRetire}
			o.Body.Retire = op.Retire{Node: op.FactRef{Author: nodeReal.Keys.Get(nodeReal.SubjectKey("A")).ID, Counter: 1}}
			return s.withOps(t, &p, func(es []Entry) []Entry {
				return append(es, Entry{Height: H, Time: TH, Tx: nodeReal.Ops[2].Tx}, Entry{Height: H, Time: TH, Tx: signedBy(&o, nil, n1)})
			})
		}},
		{"a subject key after a carried RevokeSubject the state hides", func() ([]byte, Trust) {
			s := honestSnap(t, netBuildInput(t, subjFork), &p)
			H, TH := s.file.Manifest.Height, s.file.Manifest.Time
			return s.withOps(t, &p, func(es []Entry) []Entry {
				return append(es, Entry{Height: H, Time: TH, Tx: subjReal.Ops[2].Tx}, Entry{Height: H, Time: TH, Tx: uRevoke(subjFork, TH)})
			})
		}},
		{"a subject key after its RevokedAt without the RevokeSubject", func() ([]byte, Trust) {
			subjReal.Tick()
			s := honestSnap(t, netBuildInput(t, subjReal), &p)
			H, TH := s.file.Manifest.Height, s.file.Manifest.Time
			return s.withOps(t, &p, func(es []Entry) []Entry {
				es = slices.DeleteFunc(es, func(e Entry) bool { return slices.Equal(e.Tx, subjReal.Ops[2].Tx) })
				return append(es, Entry{Height: H, Time: TH, Tx: uRevoke(subjReal, TH)})
			})
		}},
	} {
		b, tr := c.make()
		tr.HasAppHash, tr.HasManifestHash = false, false
		if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrOpSigner) {
			t.Errorf("%s: %v, want %v", c.name, err, ErrOpSigner)
		}
	}
}

func moveBefore(t testing.TB, es []Entry, tx, before []byte) []Entry {
	t.Helper()
	i := slices.IndexFunc(es, func(e Entry) bool { return slices.Equal(e.Tx, tx) })
	j := slices.IndexFunc(es, func(e Entry) bool { return slices.Equal(e.Tx, before) })
	if j < 0 {
		t.Fatal("anchor operation is not carried")
	}
	e := Entry{Height: es[j].Height, Time: es[j].Time, Tx: tx}
	if i >= 0 {
		es = slices.Delete(es, i, i+1)
		if i < j {
			j--
		}
	}
	return slices.Insert(es, j, e)
}

func moveAfter(t testing.TB, es []Entry, tx, after []byte) []Entry {
	t.Helper()
	i := slices.IndexFunc(es, func(e Entry) bool { return slices.Equal(e.Tx, tx) })
	j := slices.IndexFunc(es, func(e Entry) bool { return slices.Equal(e.Tx, after) })
	if i < 0 || j < 0 {
		t.Fatal("operation is not carried")
	}
	e := Entry{Height: es[j].Height, Time: es[j].Time, Tx: tx}
	es = slices.Insert(es, j+1, e)
	return slices.Delete(es, i, i+1)
}

func TestVerifyGrantee(t *testing.T) {
	p := DefaultParams()
	grantU := opgen.PGrant(opgen.NoEra, "U", opgen.Admin("t1"), 1, 8)
	rotated := opgen.NewNet()
	rotated.Hon(opgen.Root, grantU)
	rotated.Hon(opgen.Root, grantU)
	rotated.Hon("U", opgen.PK("rotate"))
	revokeU := opgen.PX("revokeSubj", opgen.NoEra, 0)
	revokeU.Subj = "U"
	revoked := opgen.NewNet()
	revoked.Hon(opgen.Root, grantU)
	revoked.Hon(opgen.Root, revokeU)
	regranted := opgen.NewNet()
	regranted.Hon(opgen.Root, grantU)
	regranted.Hon(opgen.Root, grantU)
	for _, n := range []*opgen.Net{rotated, revoked, regranted} {
		for i := range n.Ops {
			if !n.Ops[i].Applied() {
				t.Fatalf("op %d refused: %v", i, n.Ops[i].Err)
			}
		}
	}
	for _, c := range []struct {
		name  string
		n     *opgen.Net
		move  []byte
		after bool
	}{
		{"a Grant naming the subject's rotated-out key", rotated, rotated.Ops[2].Tx, true},
		{"a Grant to a subject revoked before it", regranted, revoked.Ops[1].Tx, false},
	} {
		s := honestSnap(t, netBuildInput(t, c.n), &p)
		b, tr := s.withOps(t, &p, func(es []Entry) []Entry {
			if c.after {
				return moveAfter(t, es, c.n.Ops[1].Tx, c.move)
			}
			return moveBefore(t, es, c.move, c.n.Ops[1].Tx)
		})
		tr.HasAppHash, tr.HasManifestHash = false, false
		if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrOpSigner) {
			t.Errorf("%s: %v, want %v", c.name, err, ErrOpSigner)
		}
	}
}

type nodeNet struct {
	*ctlNet
	a    *opgen.Key
	ctr  uint64
	era  op.EraRef
	ctrs map[string]uint64
}

func newNodeNet(t testing.TB) *nodeNet {
	t.Helper()
	nn := &nodeNet{ctlNet: newCtlNet(t, 1, 1), a: opgen.NewEd25519("ctl/a"), ctrs: map[string]uint64{}}
	nn.next()
	o := nn.op(op.KindGrant)
	o.Body.Grant = op.Grant{Subject: nn.a.Pub, Label: []byte("a"), Caps: opgen.Caps(opgen.Admin("t1")), NodeLimit: 4, DeviceLimit: 4,
		FactLimit: 4, Term: nn.tm + 100000, Guards: must1(op.NewSubjects())}
	nn.commit(nn.sign(&o, nn.quorum(), nn.a))
	nn.era = opgen.EraRefOf(nn.st, 0)
	return nn
}

func (nn *nodeNet) enroll(node string, replace *op.Replace, cosigners ...*opgen.Key) ([]byte, uint64) {
	nn.ctr++
	k := opgen.NewEd25519("ctl/" + node)
	o := op.Op{ChainID: nn.chainID, Author: nn.a.ID, HasEra: true, Era: nn.era, Counter: nn.ctr, NotAfter: nn.tm + 60, Kind: op.KindEnroll}
	o.Body.Enroll = op.Enroll{Node: k.Pub, WireGuard: [op.WireGuardKeySize]byte(opgen.NewEd25519("wg/" + node).Pub.Bytes),
		Name: []byte(node), Tags: must1(op.NewPaths()), Owner: op.Owner{Area: opgen.Path("t1")}}
	if replace != nil {
		o.Body.Enroll.HasReplace, o.Body.Enroll.Replace = true, *replace
	}
	return signedBy(&o, nil, append([]*opgen.Key{nn.a, k}, cosigners...)...), nn.ctr
}

func (nn *nodeNet) selfRetire(node string, of uint64) []byte {
	k := opgen.NewEd25519("ctl/" + node)
	nn.ctrs[node]++
	o := op.Op{ChainID: nn.chainID, Author: k.ID, Counter: nn.ctrs[node], NotAfter: nn.tm + 60, Kind: op.KindRetire}
	o.Body.Retire = op.Retire{Node: op.FactRef{Author: nn.a.ID, Counter: of}}
	return signedBy(&o, nil, k)
}

func TestVerifyTransfer(t *testing.T) {
	p := DefaultParams()
	nn := newNodeNet(t)
	nn.next()
	tx1, c1 := nn.enroll("n1", nil)
	nn.commit(tx1)
	nn.next()
	retire := nn.selfRetire("n1", c1)
	tx2, _ := nn.enroll("n2", &op.Replace{Node: op.FactRef{Author: nn.a.ID, Counter: c1}, Transfer: true}, opgen.NewEd25519("ctl/n1"))
	nn.commit(tx2)
	s := honestSnap(t, nn.after(), &p)
	if r := mustVerify(t, s.b, &s.trust, &p); r.Report.PageSigs == 0 {
		t.Fatal("no page signatures")
	}
	for _, c := range []struct {
		name string
		edit func(es []Entry) []Entry
	}{
		{"the old node's co-signature forged", func(es []Entry) []Entry {
			i := slices.IndexFunc(es, func(e Entry) bool { return slices.Equal(e.Tx, tx2) })
			es[i].Tx = withSigs(t, es[i].Tx, func(s []*sig.Signature) []*sig.Signature {
				s[2][5] ^= 1
				return s
			})
			return es
		}},
		{"the old node retired before the transfer", func(es []Entry) []Entry {
			return moveBefore(t, es, retire, tx2)
		}},
	} {
		b, tr := s.withOps(t, &p, c.edit)
		tr.HasAppHash, tr.HasManifestHash = false, false
		if _, err := Verify(b, &tr, &p); err == nil || !typed(err) {
			t.Errorf("%s: %v", c.name, err)
		} else {
			t.Logf("%s: %v", c.name, err)
		}
	}
}

func TestVerifyRevokeAtRevocation(t *testing.T) {
	p := DefaultParams()
	nn := newNodeNet(t)
	nn.next()
	own := op.Op{ChainID: nn.chainID, Author: nn.a.ID, NotAfter: nn.tm + 60, Kind: op.KindRevokeEra}
	own.Body.RevokeEra = op.RevokeEra{Era: nn.era}
	selfRevoke := signedBy(&own, nil, nn.a)
	rs := op.Op{ChainID: nn.chainID, NotAfter: nn.tm + 60, Kind: op.KindRevokeSubject}
	rs.Body.RevokeSubject = op.RevokeSubject{Subject: nn.a.ID}
	nn.commit(selfRevoke, signedBy(&rs, nn.quorum()))
	s := honestSnap(t, nn.after(), &p)
	h, tm := nn.height, nn.tm
	b, tr := s.withOps(t, &p, func(es []Entry) []Entry {
		grant := nn.src[0]
		es = slices.DeleteFunc(es, func(e Entry) bool { return slices.Equal(e.Tx, selfRevoke) || slices.Equal(e.Tx, grant.Tx) })
		return append([]Entry{grant}, append(es, Entry{Height: h, Time: tm, Tx: selfRevoke})...)
	})
	if _, err := Verify(b, &tr, &p); err != nil {
		t.Fatalf("a Revoke by its author in the block that revokes the author: %v", err)
	}
	nn.next()
	ext := op.Op{ChainID: nn.chainID, Author: nn.a.ID, HasEra: true, Era: nn.era, Counter: 1, NotAfter: tm + 60, Kind: op.KindExtend}
	ext.Body.Extend = op.Extend{Era: nn.era, Term: tm + 200000}
	b, tr = s.withOps(t, &p, func(es []Entry) []Entry {
		grant := nn.src[0]
		es = slices.DeleteFunc(es, func(e Entry) bool { return slices.Equal(e.Tx, grant.Tx) })
		return append([]Entry{grant}, append(es, Entry{Height: h, Time: tm, Tx: signedBy(&ext, nil, nn.a)})...)
	})
	if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrOpSigner) {
		t.Fatalf("a non-Revoke by its author in the block that revokes the author: %v", err)
	}
}

func TestFirstBad(t *testing.T) {
	for _, c := range []struct {
		bad  []int
		want int
	}{
		{[]int{5, 2, -1}, 2},
		{[]int{-1, 7}, 7},
		{[]int{-1, -1}, -1},
		{[]int{3}, 3},
		{[]int{-1, 9, 4, 6}, 4},
		{[]int{0, -1, 8}, 0},
		{[]int{8, -1, 0}, 0},
	} {
		ps := pageSigs{workers: make([]sigWorker, len(c.bad))}
		for i, b := range c.bad {
			ps.workers[i].bad = b
		}
		if got := ps.firstBad(); got != c.want {
			t.Errorf("%v: %d, want %d", c.bad, got, c.want)
		}
	}
}
