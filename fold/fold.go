package fold

import (
	"bytes"
	"errors"
	"math"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var (
	ErrChain     = errors.New("fold: wrong chain")
	ErrExpired   = errors.New("fold: outside the NotAfter window")
	ErrAuthor    = errors.New("fold: author cannot act")
	ErrCounter   = errors.New("fold: wrong counter")
	ErrDaily     = errors.New("fold: daily operation limit")
	ErrRight     = errors.New("fold: no right")
	ErrRef       = errors.New("fold: unknown reference")
	ErrTaken     = errors.New("fold: key, name or address taken")
	ErrLimit     = errors.New("fold: limit exceeded")
	ErrSignature = errors.New("fold: bad signature")
	ErrState     = errors.New("fold: not admissible in this state")
	ErrReserved  = errors.New("fold: a route to the network's, loopback, multicast or link-local addresses")
	ErrDNS       = errors.New("fold: a Route's DNS server outside its prefixes or in reserved addresses")
	ErrUpgrade   = errors.New("fold: the chain runs rules this release does not implement; update")
	ErrNewRules  = errors.New("fold: an Upgrade to rules this release does not implement")
	ErrOpSize    = errors.New("fold: operation larger than the rules allow")
)

type Verifier interface {
	Verify(alg sig.Alg, key []byte, msg []byte, s *sig.Signature) bool
}

type Fold struct {
	s       *state.State
	verify  Verifier
	msg     []byte
	x       ctx
	env     op.Envelope
	last    uint64
	rules   authz.Rules
	buf     []byte
	keys    []op.PubKey
	pend    []pendingSig
	anchors []state.Anchor
	known   uint64
}

func New(s *state.State, v Verifier) *Fold {
	return &Fold{s: s, verify: v, rules: authz.New(s), anchors: s.Control().Anchors, known: Rules}
}

func (f *Fold) startBlock() {
	f.anchors = f.s.Control().Anchors
}

type ctx struct {
	e         *op.Envelope
	rootKeys  []state.KID
	threshold uint8
	t         uint64
	author    state.KID
	subject   state.KID
	era       state.EID
	signers   [op.MaxSignatures]signer
	n         int
	root      signer
}

type signer struct {
	alg sig.Alg
	n   uint8
	key [sig.MaxKeySize]byte
}

func (c *ctx) actor() authz.Actor {
	return authz.Actor{Root: c.e.Op.Author.IsRoot(), Author: c.author, Subject: c.subject, Era: c.era}
}

var denied = [...]error{authz.NoRight: ErrRight, authz.BadState: ErrState, authz.BadRef: ErrRef}

func (c *ctx) cosigner(alg sig.Alg, key []byte) {
	s := &c.signers[c.n]
	s.alg, s.n = alg, uint8(copy(s.key[:], key))
	c.n++
}

func (f *Fold) Apply(e *op.Envelope, t uint64) error {
	m := f.s.Mark()
	if err := f.apply(e, t); err != nil {
		f.s.Rollback(m)
		return err
	}
	return nil
}

func (f *Fold) apply(e *op.Envelope, t uint64) error {
	o := &e.Op
	if !bytes.Equal(o.ChainID, f.s.ChainID()) {
		return ErrChain
	}
	if t == 0 {
		return ErrExpired
	}
	p := f.s.Params()
	if o.NotAfter < t || o.NotAfter-t > p.NotAfterWindow {
		return ErrExpired
	}
	v := f.s.Version(t)
	if v > f.known {
		return ErrUpgrade
	}
	if v >= 2 && (e.Size() == 0 || e.Size() > params.MaxOpBytes) {
		return ErrOpSize
	}
	x := &f.x
	x.e, x.t, x.author, x.subject, x.era, x.n = e, t, state.NoKey, state.NoKey, state.NoEra, 0
	x.rootKeys, x.threshold = f.s.Root()
	if err := f.resolveAuthor(x); err != nil {
		return err
	}
	revoke := o.Kind.IsRevoke()
	if !revoke {
		if o.Counter != f.s.LastCounter(x.author)+1 {
			return ErrCounter
		}
		if x.author != state.NoKey && uint64(f.s.DayCount(x.author, t)) >= f.budget(v, p.DailyOps, x.era) {
			return ErrDaily
		}
	}
	if err := f.kind(x); err != nil {
		return err
	}
	if err := f.verifySignatures(x); err != nil {
		return err
	}
	if !revoke {
		f.s.Touch(x.author, o.Counter, t, x.author != state.NoKey)
	}
	return nil
}

func DailyBudget(v uint64, daily, nodeLimit uint32) uint64 {
	if v < 2 {
		return uint64(daily)
	}
	return min(uint64(daily)+min(uint64(nodeLimit), params.MaxDailyBonus), math.MaxUint32)
}

func (f *Fold) budget(v uint64, daily uint32, e state.EID) uint64 {
	if e == state.NoEra {
		return DailyBudget(v, daily, 0)
	}
	return DailyBudget(v, daily, f.s.Era(e).NodeLimit)
}

func (f *Fold) resolveAuthor(x *ctx) error {
	o := &x.e.Op
	if o.Author.IsRoot() {
		return nil
	}
	k, ok := f.s.KeyByID(o.Author)
	if !ok || !f.s.KeyUsable(k, x.t) {
		return ErrAuthor
	}
	x.author = k
	key := f.s.Key(k)
	switch key.Role {
	case state.RoleSubject:
		x.subject = k
	case state.RoleNode, state.RolePool:
		if o.Kind != op.KindRetire || o.HasEra {
			return ErrAuthor
		}
	default:
		return ErrAuthor
	}
	x.cosigner(key.Alg, key.Raw())
	if !o.HasEra {
		return nil
	}
	e, ok := f.s.EraByRef(o.Era)
	if !ok {
		return ErrRef
	}
	if f.s.Era(e).Subject != x.subject || !f.s.Alive(e, x.t) {
		return ErrAuthor
	}
	x.era = e
	return nil
}

func (f *Fold) verifySignatures(x *ctx) error {
	e := x.e
	f.msg = e.AppendSigned(f.msg[:0])
	if e.Op.Author.IsRoot() {
		if len(e.RootSigs()) != int(x.threshold) {
			return ErrSignature
		}
		for _, r := range e.RootSigs() {
			if int(r.Index) >= len(x.rootKeys) {
				return ErrSignature
			}
			k := f.s.Key(x.rootKeys[r.Index])
			x.root.alg, x.root.n = k.Alg, uint8(copy(x.root.key[:], k.Raw()))
			if !f.verify.Verify(x.root.alg, x.root.key[:x.root.n], f.msg, r.Sig) {
				return ErrSignature
			}
		}
	}
	sigs := e.Sigs()
	if len(sigs) != x.n {
		return ErrSignature
	}
	for i, s := range sigs {
		k := &x.signers[i]
		if !f.verify.Verify(k.alg, k.key[:k.n], f.msg, s) {
			return ErrSignature
		}
	}
	return nil
}

type Ed25519P256 struct{}

func (Ed25519P256) Verify(alg sig.Alg, key []byte, msg []byte, s *sig.Signature) bool {
	k, err := sig.ParsePublicKey(alg, key)
	return err == nil && k.Verify(msg, s)
}
