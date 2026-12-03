package snapshot

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/internal/opgen"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

func trustOf(f *FileV2, genesis []byte) Trust {
	return Trust{OriginGenesis: sha256.Sum256(genesis), ChainID: f.Manifest.ChainID, Height: f.Manifest.Height, Time: f.Manifest.Time,
		AppHash: f.Manifest.AppHash, HasAppHash: true}
}

type snap struct {
	in    *Input
	file  FileV2
	b     []byte
	trust Trust
}

func honestSnap(t testing.TB, in *Input, p *Params) *snap {
	t.Helper()
	f := mustBuild(t, in, p)
	return &snap{in: in, file: f, b: f.Append(nil), trust: trustOf(&f, in.Genesis)}
}

func (s *snap) reseal(t testing.TB, p *Params, edit func(c *Control, pages [][]byte, head *Head)) ([]byte, Trust) {
	t.Helper()
	c := s.file.Control
	c.Ops = slices.Clone(c.Ops)
	c.Regenesis = slices.Clone(c.Regenesis)
	pages := slices.Clone(s.file.Pages())
	head := s.file.Manifest.Head
	edit(&c, pages, &head)
	g, err := NewFileV2(head, s.file.Meta, s.file.Chunks(), c, pages, p)
	if err != nil {
		t.Fatalf("reseal: %v", err)
	}
	tr := s.trust
	return g.Append(nil), tr
}

func mustVerify(t testing.TB, b []byte, tr *Trust, p *Params) *Result {
	t.Helper()
	r, err := Verify(b, tr, p)
	if err != nil {
		t.Fatalf("an honest snapshot is refused: %v", err)
	}
	if r.State.AppHash() != r.Manifest.AppHash {
		t.Fatalf("the verified state does not hash to the manifest's AppHash")
	}
	return r
}

type ctlNet struct {
	t         testing.TB
	roots     []*opgen.Key
	threshold uint8
	st        *state.State
	chain     *fold.Chain
	chainID   []byte
	doc       []byte
	src       sliceSource
	regens    []RegenEntry
	height    uint64
	tm        uint64
	counter   uint64
	fresh     int
}

func newCtlNet(t testing.TB, roots int, threshold uint8) *ctlNet {
	t.Helper()
	n := &ctlNet{t: t, threshold: threshold, chainID: []byte("writ-ctl"), tm: opgen.Start}
	var pubs []op.PubKey
	for i := range roots {
		k := opgen.NewEd25519(fmt.Sprintf("ctl/r%d", i))
		n.roots = append(n.roots, k)
		pubs = append(pubs, k.Pub)
	}
	var anchors []op.Anchor
	for i := range 4 {
		anchors = append(anchors, op.Anchor{Validator: op.ValidatorKey{byte(i + 1)}, Freshness: opgen.NewEd25519(fmt.Sprintf("ctl/f%d", i)).Pub})
	}
	prm := params.Default()
	st, err := state.New(&state.Genesis{ChainID: n.chainID, Params: prm, RootKeys: pubs, Threshold: threshold, Anchors: anchors})
	if err != nil {
		t.Fatal(err)
	}
	st.Commit()
	n.st, n.chain = st, fold.NewReplica(st, fold.Ed25519P256{}, opgen.Start)
	n.doc = genesisDoc(t, n.chainID, prm, pubs, threshold, anchors)
	return n
}

func (n *ctlNet) next() {
	n.height++
	n.tm += 10
}

func (n *ctlNet) sign(o *op.Op, signers []*opgen.Key, cosigners ...*opgen.Key) []byte {
	msg := op.AppendSigned(nil, o)
	var roots []op.RootSig
	for i, k := range signers {
		if k == nil {
			continue
		}
		s := k.Sign(msg)
		roots = append(roots, op.RootSig{Index: uint8(i), Sig: &s})
	}
	var sigs []*sig.Signature
	for _, k := range cosigners {
		s := k.Sign(msg)
		sigs = append(sigs, &s)
	}
	return op.AppendEnvelope(nil, o, roots, sigs)
}

func (n *ctlNet) op(kind op.Kind) op.Op {
	n.counter++
	return op.Op{ChainID: n.chainID, Counter: n.counter, NotAfter: n.tm + 60, Kind: kind}
}

func (n *ctlNet) quorum() []*opgen.Key {
	return n.roots[:n.threshold]
}

func (n *ctlNet) rootKeys(signers []*opgen.Key, names ...string) ([]byte, []*opgen.Key) {
	var keys []*opgen.Key
	var pubs []op.PubKey
	for _, name := range names {
		k := opgen.NewEd25519(name)
		keys, pubs = append(keys, k), append(pubs, k.Pub)
	}
	o := n.op(op.KindRootKeys)
	o.Body.RootKeys = op.RootKeys{Keys: must1(op.NewPubKeys(pubs...)), Threshold: uint8(len(names)/2 + 1)}
	return n.sign(&o, signers, keys...), keys
}

func (n *ctlNet) anchorSet(signers []*opgen.Key, validator byte) []byte {
	n.fresh++
	f := opgen.NewEd25519(fmt.Sprintf("ctl/new%d", n.fresh))
	o := n.op(op.KindAnchorSet)
	o.Body.AnchorSet = op.AnchorSet{Remove: mustV(op.NewValidators()), Add: mustA(op.NewAnchors(op.Anchor{Validator: op.ValidatorKey{validator}, Freshness: f.Pub}))}
	return n.sign(&o, signers, f)
}

func (n *ctlNet) grant(signers []*opgen.Key, name string) []byte {
	subject := opgen.NewEd25519("ctl/" + name)
	o := n.op(op.KindGrant)
	o.Body.Grant = op.Grant{Subject: subject.Pub, Label: []byte(name), Caps: opgen.Caps(opgen.Admin("t1")), NodeLimit: 1, DeviceLimit: 1,
		FactLimit: 1, Term: n.tm + 1000}
	return n.sign(&o, signers, subject)
}

func (n *ctlNet) commit(txs ...[]byte) {
	errs := make([]error, len(txs))
	if _, err := n.chain.Replay(txs, n.tm, errs); err != nil {
		n.t.Fatal(err)
	}
	for i, err := range errs {
		if err != nil {
			n.t.Fatalf("tx %d refused by the fold: %v", i, err)
		}
		n.src = append(n.src, Entry{Height: n.height, Time: n.tm, Tx: txs[i]})
	}
}

func (n *ctlNet) regen(appVersion uint64, signers []*opgen.Key) *regen.Record {
	c := n.st.Control()
	n.chainID = []byte(fmt.Sprintf("writ-ctl-%d", c.Regenesis+2))
	r := &regen.Record{Number: c.Regenesis + 1, ChainID: n.chainID, AppVersion: appVersion, Anchors: stateAnchors(n.t, n.st),
		Height: n.height, AppHash: n.st.AppHash(), GenesisTime: n.tm}
	signRecord(r, signers)
	r.Apply(n.st)
	n.chain = fold.NewReplica(n.st, fold.Ed25519P256{}, n.tm)
	n.regens = append(n.regens, RegenEntry{Height: r.Height, Record: r})
	return r
}

func (n *ctlNet) upgrade(signers []*opgen.Key, version, at uint64) []byte {
	o := n.op(op.KindUpgrade)
	o.Body.Upgrade = op.Upgrade{Version: version, At: at}
	return n.sign(&o, signers)
}

func signRecord(r *regen.Record, signers []*opgen.Key) {
	r.RootSigs = nil
	for i, k := range signers {
		if k != nil {
			r.RootSigs = append(r.RootSigs, regen.RootSig{Index: uint8(i), Sig: k.Sign(r.Message())})
		}
	}
}

func (n *ctlNet) input(height, tm uint64) *Input {
	return &Input{State: n.st, Height: height, Time: tm, AnchorsPrev: prevAnchors(n.t, n.st), Genesis: n.doc,
		Regenesis: n.regens, Source: n.src}
}

func (n *ctlNet) after() *Input {
	return n.input(n.height+1, n.tm+10)
}

func fullCtlNet(t testing.TB) (*ctlNet, []*opgen.Key) {
	n := newCtlNet(t, 3, 2)
	n.next()
	n.commit(n.grant(n.quorum(), "a"))
	n.next()
	rk, keys := n.rootKeys(n.quorum(), "ctl/r2-0", "ctl/r2-1", "ctl/r2-2")
	n.commit(rk)
	old := n.roots
	n.roots, n.threshold = keys, 2
	n.next()
	n.commit(n.anchorSet(n.quorum(), 9), n.grant(n.quorum(), "b"))
	n.next()
	n.regen(0, n.quorum())
	n.next()
	n.commit(n.anchorSet(n.quorum(), 10))
	n.next()
	n.commit(n.grant(n.quorum(), "c"))
	return n, old
}

func regenScenario(t testing.TB) *opgen.Net {
	n := opgen.NewNet()
	n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "A", opgen.Admin("t1"), 2, 10))
	n.Hon(opgen.Root, opgen.PK("rootKeys"))
	n.Hon(opgen.Root, opgen.PK("regen"))
	n.Hon(opgen.Root, opgen.PGrant(opgen.NoEra, "B", opgen.Admin("t1"), 2, 2))
	n.Hon("A", opgen.PGrant(0, "U", opgen.Admin("t1"), 1, 8))
	for i := range n.Ops {
		if !n.Ops[i].Applied() {
			t.Fatalf("op %d refused: %v", i, n.Ops[i].Err)
		}
	}
	return n
}

func TestVerifyHonest(t *testing.T) {
	p := DefaultParams()
	type honest struct {
		name string
		in   *Input
	}
	var cases []honest
	for _, sc := range opgen.Scenarios {
		n := opgen.Run(sc)
		if n.Ops[0].K == "regen" {
			continue
		}
		cases = append(cases, honest{sc.Name, netBuildInput(t, n)})
	}
	cases = append(cases, honest{"regenesis", netBuildInput(t, regenScenario(t))})
	full, _ := fullCtlNet(t)
	cases = append(cases, honest{"control", full.after()})
	for _, mode := range []opgen.Mode{opgen.Growth, opgen.Churn} {
		for _, g := range [][2]int{{200, 3000}, {500, 5000}} {
			cases = append(cases, honest{fmt.Sprintf("load %d %dx%d", mode, g[0], g[1]), loadBuildInput(t, mode, g[0], g[1])})
		}
	}
	v, err := NewVerifier(&p)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		s := honestSnap(t, c.in, &p)
		for _, partial := range []bool{false, true} {
			tr := s.trust
			tr.HasAppHash = !partial
			r, err := v.Verify(s.b, &tr)
			if err != nil {
				t.Fatalf("%s: refused: %v", c.name, err)
			}
			if r.State.AppHash() != c.in.State.AppHash() || r.Index.Len() != int(s.file.Manifest.OpsCount)+len(s.file.Control.Ops) {
				t.Fatalf("%s: state or carried operations differ", c.name)
			}
			if !slices.Equal(r.AnchorsPrev.Append(nil), c.in.AnchorsPrev.Append(nil)) {
				t.Fatalf("%s: anchorsPrev is not returned", c.name)
			}
			rep := r.Report
			if rep.Bytes != len(s.b) || rep.Ops != r.Index.Len() || rep.ControlOps != len(s.file.Control.Ops) ||
				rep.Regenesis != len(c.in.Regenesis) || rep.Records != r.State.KeyCount()+r.State.EraCount()+r.State.FactCount() {
				t.Fatalf("%s: report %+v", c.name, rep)
			}
		}
	}
	if s := honestSnap(t, full.after(), &p); mustVerify(t, s.b, &s.trust, &p).Report.ControlSigs != (2+3)+(2+1)+(2+1) {
		t.Fatalf("control signatures: %d", mustVerify(t, s.b, &s.trust, &p).Report.ControlSigs)
	}
}

func TestVerifyRefuses(t *testing.T) {
	p := DefaultParams()
	rn := regenScenario(t)
	base := honestSnap(t, netBuildInput(t, rn), &p)
	full, oldRoots := fullCtlNet(t)
	ctl := honestSnap(t, full.after(), &p)
	partOf := func(s *snap, kind PartKind) int {
		for i := range s.file.Parts {
			if s.file.Kind(i) == kind {
				return i
			}
		}
		t.Fatalf("no part of kind %d", kind)
		return 0
	}
	flipPart := func(s *snap, kind PartKind, rehash bool) ([]byte, Trust) {
		f := s.file
		f.Parts = slices.Clone(f.Parts)
		f.Manifest.PartHashes = slices.Clone(f.Manifest.PartHashes)
		i := partOf(s, kind)
		f.Parts[i] = flip(f.Parts[i], len(f.Parts[i])/2)
		tr := s.trust
		if rehash {
			f.Manifest.PartHashes[i] = PartHash(kind, i, f.Parts[i])
		}
		return f.Append(nil), tr
	}
	controlTx := func(s *snap, kind op.Kind) int {
		lim := op.Limits{MaxList: 256, MaxPathDepth: 8}
		var e op.Envelope
		for i, c := range s.file.Control.Ops {
			if err := e.Decode(c.Tx, &lim); err == nil && e.Op.Kind == kind {
				return i
			}
		}
		t.Fatalf("no control operation of kind %d", kind)
		return 0
	}
	type tc struct {
		name string
		make func() ([]byte, Trust)
		want error
	}
	cases := []tc{
		{"meta byte", func() ([]byte, Trust) { return flipPart(base, PartMeta, false) }, ErrPartHash},
		{"chunk byte", func() ([]byte, Trust) { return flipPart(base, PartChunk, false) }, ErrPartHash},
		{"control byte", func() ([]byte, Trust) { return flipPart(base, PartControl, false) }, ErrPartHash},
		{"page byte", func() ([]byte, Trust) { return flipPart(base, PartPage, false) }, ErrPartHash},
		{"chunk byte, part hash resealed", func() ([]byte, Trust) { return flipPart(base, PartChunk, true) }, ErrChunk},
		{"control byte, part hash resealed", func() ([]byte, Trust) { return flipPart(ctl, PartControl, true) }, nil},
		{"manifest byte", func() ([]byte, Trust) {
			b := slices.Clone(base.b)
			m := base.file.Manifest.Append(nil)
			at := bytes.Index(b, m) + len(m) - 3
			b[at] ^= 1
			return b, base.trust
		}, nil},
		{"AppHash of header H+1", func() ([]byte, Trust) {
			tr := base.trust
			tr.AppHash[3] ^= 1
			return base.b, tr
		}, ErrHeader},
		{"time of header H", func() ([]byte, Trust) {
			tr := base.trust
			tr.Time++
			return base.b, tr
		}, ErrHeader},
		{"height of header H", func() ([]byte, Trust) {
			tr := base.trust
			tr.Height++
			return base.b, tr
		}, ErrHeader},
		{"time(H) moved by the quorum", func() ([]byte, Trust) {
			b, tr := base.reseal(t, &p, func(_ *Control, _ [][]byte, h *Head) { h.Time += 100 })
			return b, tr
		}, ErrHeader},
		{"origin genesis pinned elsewhere", func() ([]byte, Trust) {
			tr := base.trust
			tr.OriginGenesis[0] ^= 1
			return base.b, tr
		}, ErrOrigin},
		{"another genesis document", func() ([]byte, Trust) {
			return base.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				c.Genesis = genesisDoc(t, opgen.GenesisChainID(), rn.S.Params(), []op.PubKey{opgen.NewEd25519("other").Pub}, 1,
					[]op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: rn.Keys.Get("f1").Pub}})
				c.GenesisHash = sha256.Sum256(c.Genesis)
			})
		}, ErrOrigin},
		{"manifest ChainID of another chain", func() ([]byte, Trust) {
			s := honestSnap(t, netBuildInput(t, opgen.Run(must1(opgen.ByName("sNet")))), &p)
			b, tr := s.reseal(t, &p, func(_ *Control, _ [][]byte, h *Head) { h.ChainID = []byte("writ-elsewhere") })
			tr.ChainID = []byte("writ-elsewhere")
			return b, tr
		}, ErrHead},
		{"Regenesis record signed by a non-root key", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				r := *c.Regenesis[0].Record
				signRecord(&r, []*opgen.Key{opgen.NewEd25519("stranger"), full.roots[1]})
				c.Regenesis[0].Record = &r
			})
		}, ErrTimeline},
		{"Regenesis record below the root threshold", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				r := *c.Regenesis[0].Record
				signRecord(&r, []*opgen.Key{full.roots[0]})
				c.Regenesis[0].Record = &r
			})
		}, ErrTimeline},
		{"Regenesis record signed by the replaced root", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				r := *c.Regenesis[0].Record
				signRecord(&r, oldRoots[:2])
				c.Regenesis[0].Record = &r
			})
		}, ErrTimeline},
		{"RootKeys signed by a stranger", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				i := controlTx(ctl, op.KindRootKeys)
				c.Ops[i].Tx = resign(t, c.Ops[i].Tx, []*opgen.Key{oldRoots[0], opgen.NewEd25519("stranger")}, full.roots...)
			})
		}, ErrControlSig},
		{"RootKeys below the root threshold", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				i := controlTx(ctl, op.KindRootKeys)
				c.Ops[i].Tx = resign(t, c.Ops[i].Tx, []*opgen.Key{oldRoots[0]}, full.roots...)
			})
		}, ErrControlSig},
		{"RootKeys not signed by a new key", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				i := controlTx(ctl, op.KindRootKeys)
				c.Ops[i].Tx = resign(t, c.Ops[i].Tx, oldRoots[:2], full.roots[0], full.roots[1], opgen.NewEd25519("stranger"))
			})
		}, ErrControlSig},
		{"AnchorSet signed by the replaced root", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				i := controlTx(ctl, op.KindAnchorSet)
				c.Ops[i].Tx = resign(t, c.Ops[i].Tx, oldRoots[:2], opgen.NewEd25519("ctl/new1"))
			})
		}, ErrControlSig},
		{"AnchorSet not signed by its freshness key", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				i := controlTx(ctl, op.KindAnchorSet)
				c.Ops[i].Tx = resign(t, c.Ops[i].Tx, full.quorum(), opgen.NewEd25519("stranger"))
			})
		}, ErrControlSig},
		{"RootKeys with more root signatures than the threshold", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				i := controlTx(ctl, op.KindRootKeys)
				c.Ops[i].Tx = resign(t, c.Ops[i].Tx, oldRoots, full.roots...)
			})
		}, ErrControlSig},
		{"AnchorSet signed by a stranger", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				i := controlTx(ctl, op.KindAnchorSet)
				c.Ops[i].Tx = resign(t, c.Ops[i].Tx, []*opgen.Key{full.roots[0], opgen.NewEd25519("stranger")}, opgen.NewEd25519("ctl/new1"))
			})
		}, ErrControlSig},
		{"AnchorSets changing a third in one block", func() ([]byte, Trust) {
			n := newCtlNet(t, 1, 1)
			n.next()
			n.commit(n.anchorSet(n.quorum(), 9))
			extra := n.anchorSet(n.quorum(), 10)
			s := honestSnap(t, n.after(), &p)
			return s.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				c.Ops = append(c.Ops, Entry{Height: n.height, Time: n.tm, Tx: extra})
			})
		}, ErrTimeline},
		{"genesis parameters other than the state's", func() ([]byte, Trust) {
			prm := rn.S.Params()
			prm.OrphanWindow++
			doc := genesisDoc(t, opgen.GenesisChainID(), prm, []op.PubKey{rn.Keys.Get("r1").Pub}, 1,
				[]op.Anchor{{Validator: op.ValidatorKey{1}, Freshness: rn.Keys.Get("f1").Pub}})
			b, tr := base.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				c.Genesis, c.GenesisHash = doc, sha256.Sum256(doc)
			})
			tr.OriginGenesis = sha256.Sum256(doc)
			return b, tr
		}, ErrParamsDoc},
		{"AppVersion other than the Regenesis record's", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				r := *c.Regenesis[0].Record
				r.AppVersion = 1
				signRecord(&r, oldRegenSigners(full))
				c.Regenesis[0].Record = &r
			})
		}, regen.ErrVersion},
		{"RootKeys dropped", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				i := controlTx(ctl, op.KindRootKeys)
				c.Ops = slices.Delete(c.Ops, i, i+1)
			})
		}, nil},
		{"AnchorSet dropped", func() ([]byte, Trust) {
			return ctl.reseal(t, &p, func(c *Control, _ [][]byte, _ *Head) {
				c.Ops = c.Ops[:len(c.Ops)-1]
			})
		}, ErrControlEnd},
		{"Regenesis record dropped", func() ([]byte, Trust) {
			b, tr := ctl.reseal(t, &p, func(c *Control, _ [][]byte, h *Head) {
				c.Regenesis = nil
				h.Regenesis = 0
			})
			return b, tr
		}, nil},
	}
	for _, c := range cases {
		b, tr := c.make()
		_, err := Verify(b, &tr, &p)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if !typed(err) {
			t.Errorf("%s: untyped error %v", c.name, err)
		}
	}
}

func oldRegenSigners(n *ctlNet) []*opgen.Key {
	return n.quorum()
}

func typed(err error) bool {
	var oe *OpError
	if errors.As(err, &oe) && oe.Err == nil {
		return false
	}
	for _, e := range []error{ErrFile, ErrVersion, ErrManifest, ErrLimit, ErrParts, ErrPartHash, ErrControl, ErrGenesis,
		ErrSequence, ErrPage, ErrMeta, ErrChunk, ErrOrder, ErrState, ErrGenesisDoc, ErrTimeline, ErrControlEnd, ErrParamsDoc,
		ErrOpDecode, ErrOpChain, ErrOpNotAfter, ErrOpKind, ErrOpAuthor, ErrOpCounter, ErrOpDuplicate, ErrOpRef, ErrOpKey,
		ErrHeader, ErrOrigin, ErrHead, ErrControlSig, ErrAnchorsPrev, ErrOpSigner, ErrOpSignature, ErrRecordOps, ErrOpRight, ErrOrphan, ErrBinding, ErrNarrow, ErrLimitNow, ErrUniqueNow} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

func resign(t testing.TB, tx []byte, roots []*opgen.Key, cosigners ...*opgen.Key) []byte {
	t.Helper()
	var e op.Envelope
	lim := op.Limits{MaxList: 256, MaxPathDepth: 8}
	if err := e.Decode(tx, &lim); err != nil {
		t.Fatal(err)
	}
	o := e.Op
	n := ctlNet{}
	return n.sign(&o, roots, cosigners...)
}

func TestVerifyAnchorsPrev(t *testing.T) {
	p := DefaultParams()
	n := newCtlNet(t, 1, 1)
	n.next()
	n.commit(n.grant(n.quorum(), "a"))
	n.next()
	before := stateAnchors(t, n.st)
	n.commit(n.anchorSet(n.quorum(), 9))
	after := stateAnchors(t, n.st)
	var swapped []op.Anchor
	for c := after.Cursor(); c.Next(); {
		a := c.Anchor()
		if a.Validator == (op.ValidatorKey{1}) {
			a.Freshness = opgen.NewEd25519("stranger").Pub
		}
		swapped = append(swapped, a)
	}
	otherKey := mustA(op.NewAnchors(swapped...))
	var withAddress []op.Anchor
	for c := after.Cursor(); c.Next(); {
		a := c.Anchor()
		if a.Validator == (op.ValidatorKey{1}) {
			a.HasEndpoint, a.Endpoint = true, op2(203, 0, 113, 7)
		}
		withAddress = append(withAddress, a)
	}
	addressed := mustA(op.NewAnchors(withAddress...))
	for _, c := range []struct {
		name     string
		height   uint64
		prev     op.Anchors
		accepted bool
	}{
		{"at the AnchorSet's height, the set before it", n.height, before, true},
		{"at the AnchorSet's height, the set after it", n.height, after, false},
		{"after the AnchorSet's height, the set after it", n.height + 1, after, true},
		{"after the AnchorSet's height, the set before it", n.height + 1, before, false},
		{"after the AnchorSet's height, another freshness key", n.height + 1, otherKey, false},
		{"after the AnchorSet's height, the set with an address", n.height + 1, addressed, false},
	} {
		in := n.input(c.height, n.tm+10*(c.height-n.height))
		in.AnchorsPrev = c.prev
		s := honestSnap(t, in, &p)
		r, err := Verify(s.b, &s.trust, &p)
		switch {
		case c.accepted && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.accepted && !bytes.Equal(r.AnchorsPrev.Append(nil), c.prev.Append(nil)):
			t.Errorf("%s: anchorsPrev is not returned", c.name)
		case !c.accepted && !errors.Is(err, ErrAnchorsPrev):
			t.Errorf("%s: %v, want %v", c.name, err, ErrAnchorsPrev)
		}
	}
}

func TestVerifyAnchorsPrevEndpoints(t *testing.T) {
	p := DefaultParams()
	n := rules1CtlNet(t)
	ep := op2(203, 0, 113, 7)
	n.commit(n.anchorSetOp(nil, []addAnchor{{9, ep}}))
	after := stateAnchors(t, n.st)
	if got := prevAnchors(t, n.st); !bytes.Equal(got.Bytes(), after.Bytes()) {
		t.Fatalf("AnchorsOf %x, want %x", got.Bytes(), after.Bytes())
	}
	edited := func(edit func(*op.Endpoint) bool) op.Anchors {
		var out []op.Anchor
		for c := after.Cursor(); c.Next(); {
			a := c.Anchor()
			if a.Validator == (op.ValidatorKey{9}) {
				a.HasEndpoint = edit(&a.Endpoint)
			}
			out = append(out, a)
		}
		return mustA(op.NewAnchors(out...))
	}
	for _, c := range []struct {
		name     string
		prev     op.Anchors
		accepted bool
	}{
		{"the set with its endpoint", after, true},
		{"without the endpoint", edited(func(e *op.Endpoint) bool { *e = op.Endpoint{}; return false }), false},
		{"another address", edited(func(e *op.Endpoint) bool { e.Addr.Addr[3]++; return true }), false},
		{"another service port", edited(func(e *op.Endpoint) bool { e.Port++; return true }), false},
		{"another p2p port", edited(func(e *op.Endpoint) bool { e.P2PPort++; return true }), false},
		{"another node ID", edited(func(e *op.Endpoint) bool { e.NodeID[19]++; return true }), false},
		{"an endpoint on an anchor without one", func() op.Anchors {
			var out []op.Anchor
			for c := after.Cursor(); c.Next(); {
				a := c.Anchor()
				if !a.HasEndpoint {
					a.HasEndpoint, a.Endpoint = true, op2(203, 0, 113, 8)
				}
				out = append(out, a)
			}
			return mustA(op.NewAnchors(out...))
		}(), false},
	} {
		in := n.input(n.height+1, n.tm+10)
		in.AnchorsPrev = c.prev
		s := honestSnap(t, in, &p)
		r, err := Verify(s.b, &s.trust, &p)
		switch {
		case c.accepted && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.accepted && !bytes.Equal(r.AnchorsPrev.Append(nil), c.prev.Append(nil)):
			t.Errorf("%s: anchorsPrev is not returned", c.name)
		case !c.accepted && !errors.Is(err, ErrAnchorsPrev):
			t.Errorf("%s: %v, want %v", c.name, err, ErrAnchorsPrev)
		}
	}
}

func TestVerifyReuseAllocs(t *testing.T) {
	p := DefaultParams()
	full, _ := fullCtlNet(t)
	load := honestSnap(t, loadBuildInput(t, opgen.Churn, 500, 5000), &p)
	if a := reuseAllocs(t, load, &p); a != 0 {
		t.Fatalf("%v allocations per reused check without control operations", a)
	}
	ctl := honestSnap(t, full.after(), &p)
	if a, sigs := reuseAllocs(t, ctl, &p), mustVerify(t, ctl.b, &ctl.trust, &p).Report.ControlSigs; a > float64(sigs) {
		t.Fatalf("%v allocations per reused control check over %d control signatures", a, sigs)
	}
}

func reuseAllocs(t *testing.T, s *snap, p *Params) float64 {
	v, err := NewVerifier(p)
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.Verify(s.b, &s.trust)
	if err != nil {
		t.Fatal(err)
	}
	return testing.AllocsPerRun(5, func() {
		if _, err := v.controlSigs(r.State); err != nil {
			t.Fatal(err)
		}
		if !v.anchorsPrev(r.State, r.Manifest) {
			t.Fatal("anchorsPrev")
		}
	})
}

func FuzzVerify(f *testing.F) {
	p := smallParams()
	full, _ := fullCtlNet(f)
	bases := []*snap{honestSnap(f, full.after(), &p), honestSnap(f, netBuildInput(f, regenScenario(f)), &p),
		honestSnap(f, loadBuildInput(f, opgen.Churn, 200, 3000), &p)}
	for i := range bases {
		f.Add(uint8(i), uint16(0), uint32(0), byte(0), false)
		f.Add(uint8(i), uint16(1), uint32(7), byte(1), true)
		f.Add(uint8(i), uint16(len(bases[i].file.Parts)-1), uint32(300), byte(0x80), true)
		f.Add(uint8(i), uint16(5), uint32(11), byte(0xc1), true)
	}
	entries := make([][]Entry, len(bases))
	for i, s := range bases {
		entries[i] = s.entries(f, &p)
	}
	v, err := NewVerifier(&p)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, which uint8, part uint16, at uint32, x byte, reseal bool) {
		s := bases[int(which)%len(bases)]
		if x == 0 {
			x = 1
		}
		var b []byte
		tr := s.trust
		if es := entries[int(which)%len(bases)]; reseal && x&0xc0 == 0xc0 && len(es) > 0 {
			k := int(at) % len(es)
			b, tr = s.withOps(t, &p, func(es []Entry) []Entry {
				tx := slices.Clone(es[k].Tx)
				tx[len(tx)-1-int(part)%sig.SignatureSize] ^= x
				es[k].Tx = tx
				return es
			})
			if _, err := v.Verify(b, &tr); !errors.Is(err, ErrOpSignature) {
				t.Fatalf("a flipped signature byte of operation %d: %v", k, err)
			}
			return
		}
		if reseal {
			g := s.file
			g.Parts = slices.Clone(g.Parts)
			g.Manifest.PartHashes = slices.Clone(g.Manifest.PartHashes)
			i := int(part) % len(g.Parts)
			c := slices.Clone(g.Parts[i])
			c[int(at)%len(c)] ^= x
			g.Parts[i] = c
			g.Manifest.PartHashes[i] = PartHash(g.Kind(i), i, c)
			if i == 0 {
				g.Manifest.MetaHash = sha256.Sum256(c)
			}
			b = g.Append(nil)
		} else {
			b = slices.Clone(s.b)
			b[int(at)%len(b)] ^= x
		}
		r, err := v.Verify(b, &tr)
		if err != nil {
			if !typed(err) {
				t.Fatalf("untyped error: %v", err)
			}
			return
		}
		if r.State.AppHash() != s.file.Manifest.AppHash || r.Manifest.Height != s.file.Manifest.Height {
			t.Fatalf("a corrupted snapshot is accepted with another state")
		}
	})
}

func TestVerifyStale(t *testing.T) {
	p := DefaultParams()
	deferred := func(tr Trust) Trust {
		tr.HasAppHash = false
		return tr
	}
	asHeader := func(stale, cur *snap) []byte {
		b, _ := stale.reseal(t, &p, func(_ *Control, _ [][]byte, h *Head) {
			h.Height, h.Time = cur.trust.Height, cur.trust.Time
		})
		return b
	}

	n := newCtlNet(t, 1, 1)
	n.next()
	n.commit(n.grant(n.quorum(), "a"))
	stale := honestSnap(t, n.after(), &p)
	n.next()
	n.regen(0, n.quorum())
	n.next()
	n.commit(n.grant(n.quorum(), "b"))
	cur := honestSnap(t, n.after(), &p)
	tr := deferred(cur.trust)
	if _, err := Verify(asHeader(stale, cur), &tr, &p); !errors.Is(err, ErrHeader) {
		t.Fatalf("a snapshot from before the Regenesis under the new chain's header: %v", err)
	}
	other := deferred(stale.trust)
	other.ChainID = []byte("writ-elsewhere")
	if _, err := Verify(stale.b, &other, &p); !errors.Is(err, ErrHeader) {
		t.Fatalf("a header of another chain: %v", err)
	}

	m := newCtlNet(t, 1, 1)
	m.next()
	m.commit(m.grant(m.quorum(), "a"))
	m.next()
	m.commit(m.grant(m.quorum(), "b"))
	stale = honestSnap(t, m.after(), &p)
	m.next()
	m.commit(m.grant(m.quorum(), "c"))
	m.next()
	m.commit(m.grant(m.quorum(), "d"))
	cur = honestSnap(t, m.after(), &p)
	b := asHeader(stale, cur)
	tr = deferred(cur.trust)
	r, err := Verify(b, &tr, &p)
	if err != nil || r.Bound {
		t.Fatalf("a stale snapshot of the same chain without AppHash: %v, bound %v", err, err == nil && r.Bound)
	}
	tr.HasAppHash = true
	if _, err := Verify(b, &tr, &p); !errors.Is(err, ErrHeader) {
		t.Fatalf("a stale snapshot of the same chain against AppHash(H+1): %v", err)
	}
	if r := mustVerify(t, cur.b, &cur.trust, &p); !r.Bound {
		t.Fatal("a snapshot checked against AppHash(H+1) is not bound")
	}
}
