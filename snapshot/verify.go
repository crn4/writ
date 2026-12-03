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
	ErrHeader      = errors.New("snapshot: manifest ChainID, height, time or AppHash differs from the verified headers")
	ErrOrigin      = errors.New("snapshot: genesis document is not the pinned origin genesis")
	ErrHead        = errors.New("snapshot: manifest ChainID differs from the restored state")
	ErrControlSig  = errors.New("snapshot: control operation is not signed by the root threshold of its height and its new keys")
	ErrAnchorsPrev = errors.New("snapshot: anchor set after H-1 differs from the control timeline")
)

type Trust struct {
	OriginGenesis [sha256.Size]byte
	ChainID       []byte
	Height        uint64
	Time          uint64
	AppHash       [sha256.Size]byte
	HasAppHash    bool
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
}

type Verifier struct {
	p    Params
	file FileV2
	ix   Index
	res  Result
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
	st, err := v.file.State()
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
	c := &v.file.Control
	v.res = Result{State: st, Index: &v.ix, Manifest: m, Control: c, AnchorsPrev: m.AnchorsPrev, Bound: t.HasAppHash,
		Report: Report{Bytes: len(b), Records: st.KeyCount() + st.EraCount() + st.FactCount(), Ops: v.ix.Len(), ControlOps: len(c.Ops),
			Regenesis: len(c.Regenesis), ControlSigs: sigs, PageSigs: pageSigs, CheckedEras: v.rt.eras, CheckedFacts: v.rt.facts, SigTime: sigTime, Time: time.Since(begin)}}
	return &v.res, nil
}

func (v *Verifier) trusted(m *Manifest, t *Trust) error {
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
		if !anchorIn(st, set, &a) {
			return false
		}
	}
	return true
}

func anchorIn(st *state.State, set []state.Anchor, a *op.Anchor) bool {
	for i := range set {
		if set[i].Validator == a.Validator {
			return set[i].Endpoint == a.Endpoint && st.Key(set[i].Freshness).ID == a.Freshness.ID()
		}
	}
	return false
}
