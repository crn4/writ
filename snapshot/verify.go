package snapshot

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var (
	ErrManifestHash = errors.New("snapshot: manifest does not match the hash the anchors sign")
	ErrHeader       = errors.New("snapshot: manifest ChainID, height, time or AppHash differs from the verified headers")
	ErrOrigin       = errors.New("snapshot: genesis document is not the pinned origin genesis")
	ErrHead         = errors.New("snapshot: manifest ChainID differs from the restored state")
	ErrControlSig   = errors.New("snapshot: control operation is not signed by the root threshold of its height and its new keys")
	ErrAnchorsPrev  = errors.New("snapshot: anchor set after H-1 differs from the control timeline")
)

type Trust struct {
	OriginGenesis   [sha256.Size]byte
	ChainID         []byte
	Height          uint64
	Time            uint64
	AppHash         [sha256.Size]byte
	HasAppHash      bool
	ManifestHash    [sha256.Size]byte
	HasManifestHash bool
}

type Inclusion struct {
	Height uint64
	Time   uint64
}

type Report struct {
	Bytes        int
	Records      int
	Ops          int
	ControlOps   int
	Regenesis    int
	ControlSigs  int
	PageSigs     int
	CheckedEras  int
	CheckedFacts int
	SigTime      time.Duration
	Time         time.Duration
}

type Result struct {
	State       *state.State
	Index       *Index
	Manifest    *Manifest
	Control     *Control
	AnchorsPrev op.Anchors
	Bound       bool
	Report      Report
	incl        *inclusions
}

func (r *Result) Included(author op.KeyID, counter uint64) (Inclusion, bool) {
	return r.incl.find(r.Index, author, counter)
}

type Verifier struct {
	p    Params
	file FileV2
	ix   Index
	res  Result
	incl inclusions
	env  op.Envelope
	msg  []byte
	pubs []op.PubKey
	buf  []byte
	sigs pageSigs
	rt   rights
}

func NewVerifier(p *Params) (*Verifier, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &Verifier{p: *p}, nil
}

func Verify(b []byte, t *Trust, p *Params) (*Result, error) {
	v, err := NewVerifier(p)
	if err != nil {
		return nil, err
	}
	return v.Verify(b, t)
}

func (v *Verifier) Verify(b []byte, t *Trust) (*Result, error) {
	begin := time.Now()
	v.res = Result{}
	f, err := DecodeFileV2(b, &v.p)
	if err != nil {
		return nil, err
	}
	v.file = f
	m := &v.file.Manifest
	if err := v.trusted(m, t); err != nil {
		return nil, err
	}
	st, err := v.restore()
	if err != nil {
		return nil, err
	}
	if string(m.ChainID) != string(st.ChainID()) {
		return nil, ErrHead
	}
	if err := v.ix.Build(st, &v.file, &v.p); err != nil {
		return nil, err
	}
	sigs, err := v.controlSigs(st)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	pageSigs, err := v.pageSigs(st)
	if err != nil {
		return nil, err
	}
	sigTime := time.Since(start)
	if err := v.rights(st, m.Time); err != nil {
		return nil, err
	}
	if !v.anchorsPrev(st, m) {
		return nil, ErrAnchorsPrev
	}
	v.incl.build(&v.ix, st.Keys())
	c := &v.file.Control
	v.res = Result{State: st, Index: &v.ix, Manifest: m, Control: c, AnchorsPrev: m.AnchorsPrev, Bound: t.HasAppHash, incl: &v.incl,
		Report: Report{Bytes: len(b), Records: st.Keys() + st.Eras() + st.Facts(), Ops: v.ix.Len(), ControlOps: len(c.Ops),
			Regenesis: len(c.Regenesis), ControlSigs: sigs, PageSigs: pageSigs, CheckedEras: v.rt.eras, CheckedFacts: v.rt.facts, SigTime: sigTime, Time: time.Since(begin)}}
	return &v.res, nil
}

func (v *Verifier) trusted(m *Manifest, t *Trust) error {
	if t.HasManifestHash {
		v.buf = m.Append(v.buf[:0])
		if ManifestHash(v.buf) != t.ManifestHash {
			return ErrManifestHash
		}
	}
	if string(m.ChainID) != string(t.ChainID) {
		return ErrHeader
	}
	if m.Height != t.Height || m.Time != t.Time {
		return ErrHeader
	}
	if t.HasAppHash && m.AppHash != t.AppHash {
		return ErrHeader
	}
	if v.file.Control.GenesisHash != t.OriginGenesis {
		return ErrOrigin
	}
	return nil
}

func (v *Verifier) restore() (*state.State, error) {
	r, err := NewRestorer(v.file.Meta, v.file.Manifest.AppHash)
	if err != nil {
		return nil, err
	}
	for i, chunk := range v.file.Chunks() {
		if err := r.Apply(i, chunk); err != nil {
			return nil, err
		}
	}
	return r.Finish()
}

func (v *Verifier) controlSigs(st *state.State) (int, error) {
	lim := st.Params().Limits
	n := 0
	for pos := range uint32(v.ix.Len()) {
		o := v.ix.Op(pos)
		if o.Part != ControlPart {
			continue
		}
		if err := v.env.Decode(v.ix.Tx(pos), &lim); err != nil {
			return n, &OpError{Op: pos, Height: o.Height, Err: fmt.Errorf("%w: %w", ErrOpDecode, err)}
		}
		k, err := v.controlSig(st, pos)
		n += k
		if err != nil {
			return n, &OpError{Op: pos, Height: o.Height, Err: err}
		}
	}
	return n, nil
}

func (v *Verifier) controlSig(st *state.State, pos uint32) (int, error) {
	e := &v.env
	keys, threshold := v.ix.RootAt(pos)
	roots := e.RootSigs()
	if len(roots) != int(threshold) {
		return 0, ErrControlSig
	}
	v.msg = e.AppendSigned(v.msg[:0])
	n := 0
	for _, r := range roots {
		if int(r.Index) >= len(keys) {
			return n, ErrControlSig
		}
		k := st.Key(keys[r.Index])
		n++
		if !verifySig(k.Alg, k.Raw(), v.msg, r.Sig) {
			return n, ErrControlSig
		}
	}
	v.pubs = e.Op.AppendIntroduced(v.pubs[:0])
	sigs := e.Sigs()
	if len(sigs) != len(v.pubs) {
		return n, ErrControlSig
	}
	for i, s := range sigs {
		n++
		if !verifySig(v.pubs[i].Alg, v.pubs[i].Bytes, v.msg, s) {
			return n, ErrControlSig
		}
	}
	return n, nil
}

func verifySig(alg sig.Alg, key, msg []byte, s *sig.Signature) bool {
	pub, err := sig.ParsePublicKey(alg, key)
	return err == nil && pub.Verify(msg, s)
}

func (v *Verifier) anchorsPrev(st *state.State, m *Manifest) bool {
	ops := v.ix.ops
	p := sort.Search(len(ops), func(i int) bool { return ops[i].Height >= m.Height })
	set := v.ix.AnchorsAt(uint32(p))
	if m.AnchorsPrev.Len() != len(set) {
		return false
	}
	for c := m.AnchorsPrev.Cursor(); c.Next(); {
		a := c.Anchor()
		if !anchorIn(st, set, a.Validator, a.Freshness.ID()) {
			return false
		}
	}
	return true
}

func anchorIn(st *state.State, set []state.Anchor, v op.ValidatorKey, id op.KeyID) bool {
	for _, a := range set {
		if a.Validator == v {
			return st.Key(a.Freshness).ID == id
		}
	}
	return false
}

type inclusions struct {
	start []uint32
	pos   []uint32
	fill  []uint32
	keys  int
}

func (in *inclusions) bucket(o *Carried) (int, bool) {
	switch {
	case o.Kind.IsRevoke():
		return 0, false
	case o.Flags&FlagRoot != 0:
		return in.keys, true
	}
	return int(o.Author), true
}

func (in *inclusions) build(ix *Index, keys int) {
	in.keys = keys
	in.start = grow(in.start, keys+2)
	clear(in.start)
	n := 0
	for i := range ix.ops {
		if b, ok := in.bucket(&ix.ops[i]); ok {
			in.start[b+1]++
			n++
		}
	}
	for i := 1; i < len(in.start); i++ {
		in.start[i] += in.start[i-1]
	}
	in.fill = grow(in.fill, keys+1)
	copy(in.fill, in.start[:keys+1])
	in.pos = grow(in.pos, n)
	for i := range ix.ops {
		if b, ok := in.bucket(&ix.ops[i]); ok {
			in.pos[in.fill[b]] = uint32(i)
			in.fill[b]++
		}
	}
}

func (in *inclusions) find(ix *Index, author op.KeyID, counter uint64) (Inclusion, bool) {
	b := in.keys
	if !author.IsRoot() {
		k, ok := ix.st.KeyByID(author)
		if !ok {
			return Inclusion{}, false
		}
		b = int(k)
	}
	ps := in.pos[in.start[b]:in.start[b+1]]
	i := sort.Search(len(ps), func(i int) bool { return ix.ops[ps[i]].Counter >= counter })
	if i == len(ps) || ix.ops[ps[i]].Counter != counter {
		return Inclusion{}, false
	}
	o := &ix.ops[ps[i]]
	return Inclusion{Height: o.Height, Time: o.Time}, true
}
