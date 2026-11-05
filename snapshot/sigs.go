package snapshot

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var (
	ErrOpSigner    = errors.New("snapshot: a signing role is held by another key at that height, or its key is dead by then")
	ErrOpSignature = errors.New("snapshot: a signature of a carried operation does not verify")
)

type sigItem struct {
	sig  *sig.Signature
	pos  uint32
	msg  uint32
	mlen uint32
	key  uint32
	klen uint32
	alg  sig.Alg
}

type sigWorker struct {
	batch sig.Batch
	bad   int
}

type pageSigs struct {
	items   []sigItem
	arena   []byte
	keys    []byte
	removed []uint32
	workers []sigWorker
	next    atomic.Int64
	wg      sync.WaitGroup
	env     op.Envelope
	v       *Verifier
}

func (ps *pageSigs) reset(v *Verifier, facts int) {
	ps.v = v
	ps.items, ps.arena, ps.keys = ps.items[:0], ps.arena[:0], ps.keys[:0]
	ps.removed = grow(ps.removed, facts)
	for i := range ps.removed {
		ps.removed[i] = NoOp
	}
	if len(ps.workers) != v.p.VerifyThreads {
		ps.workers = make([]sigWorker, v.p.VerifyThreads)
	}
}

func (v *Verifier) pageSigs(st *state.State) (int, error) {
	ps := &v.sigs
	ps.reset(v, st.Facts())
	lim := st.Params().Limits
	for pos := range uint32(v.ix.Len()) {
		o := v.ix.Op(pos)
		if o.Part == ControlPart {
			continue
		}
		if err := ps.env.Decode(v.ix.Tx(pos), &lim); err != nil {
			return 0, &OpError{Op: pos, Height: o.Height, Err: fmt.Errorf("%w: %w", ErrOpDecode, err)}
		}
		if err := ps.op(st, pos, o); err != nil {
			return 0, &OpError{Op: pos, Height: o.Height, Err: err}
		}
	}
	if bad := ps.verify(); bad >= 0 {
		pos := ps.items[bad].pos
		return 0, &OpError{Op: pos, Height: v.ix.Op(pos).Height, Err: ErrOpSignature}
	}
	return len(ps.items), nil
}

func (ps *pageSigs) add(pos uint32, alg sig.Alg, key []byte, msg, mlen uint32, s *sig.Signature) {
	at := uint32(len(ps.keys))
	ps.keys = append(ps.keys, key...)
	ps.items = append(ps.items, sigItem{sig: s, pos: pos, msg: msg, mlen: mlen, key: at, klen: uint32(len(key)), alg: alg})
}

func (ps *pageSigs) op(st *state.State, pos uint32, c *Carried) error {
	e := &ps.env
	o := &e.Op
	at := uint32(len(ps.arena))
	ps.arena = e.AppendSigned(ps.arena)
	n := uint32(len(ps.arena)) - at
	sigs := e.Sigs()
	if o.Author.IsRoot() {
		keys, threshold := ps.v.ix.RootAt(pos)
		roots := e.RootSigs()
		if len(roots) != int(threshold) {
			return ErrOpSigner
		}
		for _, r := range roots {
			if int(r.Index) >= len(keys) {
				return ErrOpSigner
			}
			k := st.Key(keys[r.Index])
			ps.add(pos, k.Alg, k.Raw(), at, n, r.Sig)
		}
	} else {
		if !ps.authorAlive(st, pos, c) {
			return ErrOpSigner
		}
		if len(sigs) == 0 {
			return ErrOpSigner
		}
		k := st.Key(c.Author)
		ps.add(pos, k.Alg, k.Raw(), at, n, sigs[0])
		sigs = sigs[1:]
	}
	return ps.cosigners(st, pos, c, sigs, at, n)
}

func (ps *pageSigs) cosigners(st *state.State, pos uint32, c *Carried, sigs []*sig.Signature, at, n uint32) error {
	b := &ps.env.Op.Body
	want := 0
	var key op.PubKey
	switch c.Kind {
	case op.KindGrant:
		key, want = b.Grant.Subject, 1
		if b.Grant.Label == nil && !ps.grantee(st, pos, c, key.ID()) {
			return ErrOpSigner
		}
	case op.KindRotate:
		key, want = b.Rotate.New, 1
	case op.KindInvite:
		key, want = b.Invite.Key, 1
	case op.KindPool:
		key, want = b.Pool.Key, 1
	case op.KindEnroll:
		key, want = b.Enroll.Node, 1
		if b.Enroll.HasReplace && b.Enroll.Replace.Transfer {
			want = 2
		}
	}
	if len(sigs) != want {
		return ErrOpSigner
	}
	if want > 0 {
		ps.add(pos, key.Alg, key.Bytes, at, n, sigs[0])
	}
	if want == 2 {
		old := state.FID(c.Target)
		if !ps.holderAlive(st, c, old, true) {
			return ErrOpSigner
		}
		k := st.Key(st.Node(old).Key)
		ps.add(pos, k.Alg, k.Raw(), at, n, sigs[1])
	}
	if removes(c) && ps.removed[c.Target] == NoOp {
		ps.removed[c.Target] = pos
	}
	return nil
}

func removes(c *Carried) bool {
	return (c.Kind == op.KindRetire || c.Kind == op.KindEnroll) && c.Target != NoOp
}

func (ps *pageSigs) authorAlive(st *state.State, pos uint32, c *Carried) bool {
	key := st.Key(c.Author)
	switch key.Role {
	case state.RoleSubject:
		cur, ok := ps.v.ix.KeyAt(c.Subject, pos)
		return ok && cur == c.Author && ps.subjectAlive(st, pos, c, c.Subject)
	case state.RoleNode, state.RolePool:
		f := state.FID(key.Owner)
		return ps.holderAlive(st, c, f, removes(c) && state.FID(c.Target) == f)
	}
	return true
}

func (ps *pageSigs) grantee(st *state.State, pos uint32, c *Carried, id op.KeyID) bool {
	k, ok := st.KeyByID(id)
	if !ok {
		return false
	}
	subject := st.Subject(k)
	if cur, ok := ps.v.ix.KeyAt(subject, pos); ok && cur != k {
		return false
	}
	return ps.subjectAlive(st, pos, c, subject)
}

func (ps *pageSigs) subjectAlive(st *state.State, pos uint32, c *Carried, subject state.KID) bool {
	for _, ev := range ps.v.ix.SubjectEvents(subject) {
		if ev.Op >= pos {
			break
		}
		if ev.Kind == EvRevoke {
			return false
		}
	}
	r := st.Key(subject).RevokedAt
	return r == 0 || c.Time < r || c.Time == r && c.Kind.IsRevoke()
}

func (ps *pageSigs) holderAlive(st *state.State, c *Carried, f state.FID, self bool) bool {
	if ps.removed[f] != NoOp {
		return false
	}
	r := st.NodeRemoval(f)
	return c.Time < r || self && c.Time == r
}

func (ps *pageSigs) verify() int {
	n := len(ps.items)
	if n == 0 {
		return -1
	}
	for i := range ps.workers {
		ps.workers[i].bad = -1
	}
	ps.next.Store(0)
	threads := min(len(ps.workers), (n+ps.v.p.BatchSize-1)/ps.v.p.BatchSize)
	ps.wg.Add(threads - 1)
	for w := 1; w < threads; w++ {
		go ps.work(w, true)
	}
	ps.work(0, false)
	ps.wg.Wait()
	return ps.firstBad()
}

func (ps *pageSigs) firstBad() int {
	bad := -1
	for i := range ps.workers {
		if b := ps.workers[i].bad; b >= 0 && (bad < 0 || b < bad) {
			bad = b
		}
	}
	return bad
}

func (ps *pageSigs) work(w int, spawned bool) {
	if spawned {
		defer ps.wg.Done()
	}
	wk := &ps.workers[w]
	size := ps.v.p.BatchSize
	n := len(ps.items)
	for {
		lo := int(ps.next.Add(1)-1) * size
		if lo >= n {
			return
		}
		hi := min(lo+size, n)
		wk.batch.Reset()
		for i := lo; i < hi; i++ {
			it := &ps.items[i]
			wk.batch.Add(it.alg, ps.keys[it.key:it.key+it.klen:it.key+it.klen], ps.arena[it.msg:it.msg+it.mlen:it.msg+it.mlen], it.sig)
		}
		if wk.batch.Verify() {
			continue
		}
		for j := range hi - lo {
			if !wk.batch.Valid(j) {
				if wk.bad < 0 || lo+j < wk.bad {
					wk.bad = lo + j
				}
				break
			}
		}
	}
}
