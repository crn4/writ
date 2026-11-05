package snapshot

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const (
	NoOp        = ^uint32(0)
	ControlPart = ^uint32(0)
)

var (
	ErrOpDecode    = errors.New("snapshot: carried operation does not decode")
	ErrOpChain     = errors.New("snapshot: carried operation names another chain than the one at its height")
	ErrOpNotAfter  = errors.New("snapshot: block time outside the carried operation's NotAfter window")
	ErrOpKind      = errors.New("snapshot: operation kind not allowed in its part")
	ErrOpAuthor    = errors.New("snapshot: carried operation's author is unknown or cannot act so")
	ErrOpCounter   = errors.New("snapshot: Counter of a key does not rise")
	ErrOpDuplicate = errors.New("snapshot: operation carried twice")
	ErrOpRef       = errors.New("snapshot: carried operation names a record the state lacks")
	ErrOpKey       = errors.New("snapshot: introduced key is outside the state, of another record or introduced twice")
)

type OpError struct {
	Op     uint32
	Height uint64
	Err    error
}

func (e *OpError) Error() string {
	return fmt.Sprintf("snapshot: operation %d at height %d: %v", e.Op, e.Height, e.Err)
}

func (e *OpError) Unwrap() error {
	return e.Err
}

const (
	FlagByInvite uint8 = 1 << iota
	FlagRoot
)

type Carried struct {
	Height  uint64
	Time    uint64
	Counter uint64
	Author  state.KID
	Subject state.KID
	Era     state.EID
	First   uint32
	N       uint32
	Target  uint32
	Lo      uint32
	Mid     uint32
	Hi      uint32
	Part    uint32
	Off     uint32
	Len     uint32
	Kind    op.Kind
	Flags   uint8
}

type grouped struct {
	e       Entry
	part    uint32
	off     uint32
	counter uint64
	revoke  bool
	root    bool
}

type revokeID struct {
	id [sha256.Size]byte
	op uint32
}

type Index struct {
	st       *state.State
	control  *Control
	pages    [][]byte
	bounds   Bounds
	lim      op.Limits
	window   uint64
	env      op.Envelope
	scratch  []byte
	ops      []Carried
	refs     []uint32
	eras     table
	facts    table
	subjects table
	introAt  []uint32
	counters []uint64
	revokes  []revokeID
	origin   origin
	tl       timeline
	seq      sequence
	lastTime uint64
	group    []grouped
	next     int
}

func (ix *Index) controlBefore(h, counter uint64, byCounter bool) error {
	ops := ix.control.Ops
	for ; ix.next < len(ops) && ops[ix.next].Height < h; ix.next++ {
		if err := ix.add(&ops[ix.next], ControlPart, uint32(ix.next)); err != nil {
			return err
		}
	}
	for ; byCounter && ix.next < len(ops) && ops[ix.next].Height == h; ix.next++ {
		if _, c, _ := op.PeekRoot(ops[ix.next].Tx); c >= counter {
			return nil
		}
		if err := ix.add(&ops[ix.next], ControlPart, uint32(ix.next)); err != nil {
			return err
		}
	}
	return nil
}

func (ix *Index) controlAt(h uint64) bool {
	return ix.next < len(ix.control.Ops) && ix.control.Ops[ix.next].Height == h
}

func (ix *Index) push(e Entry, part, off uint32) {
	g := grouped{e: e, part: part, off: off}
	var err error
	g.root, g.counter, err = op.PeekRoot(e.Tx)
	g.revoke = err == nil && g.counter == 0
	ix.group = append(ix.group, g)
}

func (ix *Index) flushGroup() error {
	h := ix.group[0].e.Height
	if err := ix.controlBefore(h, 0, false); err != nil {
		return err
	}
	for i := range ix.group {
		if g := &ix.group[i]; g.revoke {
			if err := ix.add(&g.e, g.part, g.off); err != nil {
				return err
			}
		}
	}
	for i := range ix.group {
		g := &ix.group[i]
		if g.revoke {
			continue
		}
		if g.root {
			if err := ix.controlBefore(h, g.counter, true); err != nil {
				return err
			}
		}
		if err := ix.add(&g.e, g.part, g.off); err != nil {
			return err
		}
	}
	ix.group = ix.group[:0]
	return ix.controlBefore(h+1, 0, false)
}

func (ix *Index) Len() int {
	return len(ix.ops)
}

func (ix *Index) Op(i uint32) *Carried {
	return &ix.ops[i]
}

func (ix *Index) Refs(lo, hi uint32) []uint32 {
	return ix.refs[lo:hi]
}

func (ix *Index) Tx(i uint32) []byte {
	o := &ix.ops[i]
	if o.Part == ControlPart {
		return ix.control.Ops[o.Off].Tx
	}
	if int(o.Part) >= len(ix.pages) {
		return nil
	}
	return ix.pages[o.Part][o.Off : o.Off+o.Len]
}

func (ix *Index) LastCounter(k state.KID) uint64 {
	return ix.counters[k]
}

var errReorder = errors.New("snapshot: a Revoke follows another operation of its height")

func (ix *Index) Build(st *state.State, f *FileV2, p *Params) error {
	err := ix.build(st, f, p, false)
	if err == errReorder {
		err = ix.build(st, f, p, true)
	}
	return err
}

func (ix *Index) build(st *state.State, f *FileV2, p *Params, grouped bool) error {
	if err := ix.begin(st, &f.Control, f.Pages(), f.Manifest.Bounds()); err != nil {
		return err
	}
	var r PageReader
	r.Reset(p, ix.bounds)
	height, mixed := uint64(0), false
	for pi, page := range ix.pages {
		if err := r.Open(page); err != nil {
			return err
		}
		for e, ok := r.Next(); ok; e, ok = r.Next() {
			off := uint32(r.d.Offset() - len(e.Tx))
			if len(ix.group) > 0 && ix.group[0].e.Height != e.Height {
				if err := ix.flushGroup(); err != nil {
					return err
				}
			}
			if err := ix.controlBefore(e.Height, 0, false); err != nil {
				return err
			}
			if grouped || len(ix.group) > 0 || ix.controlAt(e.Height) {
				ix.push(e, uint32(pi), off)
				continue
			}
			if e.Height != height {
				height, mixed = e.Height, false
			}
			if err := ix.add(&e, uint32(pi), off); err != nil {
				return err
			}
			if !ix.ops[len(ix.ops)-1].Kind.IsRevoke() {
				mixed = true
			} else if mixed {
				return errReorder
			}
		}
		if r.Err() != nil {
			return r.Err()
		}
	}
	return ix.end()
}

func (ix *Index) begin(st *state.State, c *Control, pages [][]byte, b Bounds) error {
	if err := ix.reset(st, c, pages, b); err != nil {
		return err
	}
	if err := ix.startTimeline(); err != nil {
		return err
	}
	ix.next = 0
	ix.group = ix.group[:0]
	return nil
}

func (ix *Index) feed(e Entry, part, off uint32) error {
	if len(ix.group) > 0 && ix.group[0].e.Height != e.Height {
		if err := ix.flushGroup(); err != nil {
			return err
		}
	}
	if err := ix.controlBefore(e.Height, 0, false); err != nil {
		return err
	}
	ix.push(e, part, off)
	return nil
}

func (ix *Index) flushHeight() error {
	if len(ix.group) == 0 {
		return nil
	}
	return ix.flushGroup()
}

func (ix *Index) end() error {
	if err := ix.flushHeight(); err != nil {
		return err
	}
	if err := ix.controlBefore(ix.bounds.Height+1, 0, false); err != nil {
		return err
	}
	if err := ix.finishTimeline(); err != nil {
		return err
	}
	slices.SortFunc(ix.revokes, func(a, b revokeID) int { return bytes.Compare(a.id[:], b.id[:]) })
	for i := 1; i < len(ix.revokes); i++ {
		if ix.revokes[i].id == ix.revokes[i-1].id {
			later := max(ix.revokes[i].op, ix.revokes[i-1].op)
			return &OpError{Op: later, Height: ix.ops[later].Height, Err: ErrOpDuplicate}
		}
	}
	ix.eras.build(ix.st.Eras())
	ix.facts.build(ix.st.Facts())
	ix.subjects.build(ix.st.Keys())
	return nil
}

func (ix *Index) reset(st *state.State, c *Control, pages [][]byte, b Bounds) error {
	ix.st, ix.control, ix.pages, ix.bounds = st, c, pages, b
	prm := st.Params()
	ix.lim, ix.window = prm.Limits, prm.NotAfterWindow
	ix.ops, ix.refs, ix.revokes = ix.ops[:0], ix.refs[:0], ix.revokes[:0]
	ix.eras.reset()
	ix.facts.reset()
	ix.subjects.reset()
	n := st.Keys()
	ix.introAt = grow(ix.introAt, n)
	for i := range ix.introAt {
		ix.introAt[i] = NoOp
	}
	if cap(ix.counters) < n {
		ix.counters = make([]uint64, n)
	}
	ix.counters = ix.counters[:n]
	clear(ix.counters)
	ix.seq = sequence{bounds: ix.bounds}
	ix.lastTime = 0
	return ix.origin.load(c.Genesis, c.GenesisHash)
}

func (ix *Index) fail(pos uint32, h uint64, err error) error {
	return &OpError{Op: pos, Height: h, Err: err}
}

func (ix *Index) add(e *Entry, part, off uint32) error {
	pos := uint32(len(ix.ops))
	if !ix.seq.next(e.Height, e.Time) {
		return ix.fail(pos, e.Height, ErrSequence)
	}
	if err := ix.regenBefore(e.Height); err != nil {
		return err
	}
	env := &ix.env
	if err := env.Decode(e.Tx, &ix.lim); err != nil {
		return ix.fail(pos, e.Height, fmt.Errorf("%w: %w", ErrOpDecode, err))
	}
	o := &env.Op
	c := Carried{Height: e.Height, Time: e.Time, Counter: o.Counter, Author: state.NoKey, Subject: state.NoKey, Era: state.NoEra,
		First: NoOp, Target: NoOp, Lo: uint32(len(ix.refs)), Part: part, Off: off, Len: uint32(len(e.Tx)), Kind: o.Kind}
	c.Mid, c.Hi = c.Lo, c.Lo
	if err := ix.envelope(pos, &c, o, part == ControlPart); err != nil {
		return ix.fail(pos, e.Height, err)
	}
	if err := ix.body(pos, &c, o); err != nil {
		return ix.fail(pos, e.Height, err)
	}
	ix.ops = append(ix.ops, c)
	ix.lastTime = e.Time
	return nil
}

func control(k op.Kind) bool {
	return k == op.KindRootKeys || k == op.KindAnchorSet
}

func (ix *Index) envelope(pos uint32, c *Carried, o *op.Op, inControl bool) error {
	if !bytes.Equal(o.ChainID, ix.ChainIDAt(c.Height)) {
		return ErrOpChain
	}
	if o.NotAfter < c.Time || o.NotAfter-c.Time > ix.window {
		return ErrOpNotAfter
	}
	if control(o.Kind) != inControl {
		return ErrOpKind
	}
	root := o.Author.IsRoot()
	if root {
		c.Flags |= FlagRoot
	} else {
		k, ok := ix.st.KeyByID(o.Author)
		if !ok {
			return ErrOpAuthor
		}
		c.Author = k
		switch ix.st.Key(k).Role {
		case state.RoleSubject:
			c.Subject = ix.st.Subject(k)
		case state.RoleInvite:
			if o.Kind != op.KindEnroll || !o.Body.Enroll.ByInvite {
				return ErrOpAuthor
			}
			c.Flags |= FlagByInvite
		case state.RoleNode, state.RolePool:
			if o.Kind != op.KindRetire {
				return ErrOpAuthor
			}
		default:
			return ErrOpAuthor
		}
	}
	if control(o.Kind) && !root {
		return ErrOpAuthor
	}
	if o.Kind == op.KindEnroll && o.Body.Enroll.ByInvite && c.Flags&FlagByInvite == 0 {
		return ErrOpAuthor
	}
	if o.Kind.IsRevoke() {
		var id [sha256.Size]byte
		id, ix.scratch = ix.env.ID(ix.scratch)
		ix.revokes = append(ix.revokes, revokeID{id: id, op: pos})
	} else if root {
		if o.Counter <= ix.tl.rootLast {
			return ErrOpCounter
		}
		ix.tl.rootLast = o.Counter
	} else {
		if o.Counter <= ix.counters[c.Author] {
			return ErrOpCounter
		}
		ix.counters[c.Author] = o.Counter
	}
	if o.HasEra {
		e, ok := ix.st.EraByRef(o.Era)
		if !ok {
			return ErrOpRef
		}
		c.Era = e
	}
	return nil
}

func (ix *Index) introduce(id op.KeyID, role state.Role, owner uint32, pos uint32) (state.KID, error) {
	k, ok := ix.st.KeyByID(id)
	if !ok {
		return state.NoKey, ErrOpKey
	}
	key := ix.st.Key(k)
	if key.Role != role || key.Owner != owner || ix.introAt[k] != NoOp {
		return state.NoKey, ErrOpKey
	}
	ix.introAt[k] = pos + 1
	return k, nil
}

func (ix *Index) era(r op.EraRef) (state.EID, error) {
	e, ok := ix.st.EraByRef(r)
	if !ok {
		return state.NoEra, ErrOpRef
	}
	return e, nil
}

func (ix *Index) fact(r op.FactRef) (state.FID, error) {
	f, ok := ix.st.FactByRef(r)
	if !ok {
		return state.NoFact, ErrOpRef
	}
	return f, nil
}

func (ix *Index) created(c *Carried, o *op.Op, kinds ...state.FactKind) error {
	first, err := ix.fact(op.FactRef{Author: o.Author, Counter: o.Counter})
	if err != nil {
		return err
	}
	if !slices.Contains(kinds, ix.st.Fact(first).Kind) {
		return ErrOpRef
	}
	n := uint32(1)
	for {
		if _, ok := ix.st.FactByRef(op.FactRef{Author: o.Author, Counter: o.Counter, Index: n}); !ok {
			break
		}
		n++
	}
	c.First, c.N = uint32(first), n
	return nil
}

func (ix *Index) createFacts(pos uint32, c *Carried, invite state.FID) {
	for f := c.First; f < c.First+c.N; f++ {
		ix.facts.add(f, Event{Op: pos, Kind: EvCreate, Ref: uint32(c.Era), Aux: uint32(invite)})
	}
}

func (ix *Index) body(pos uint32, c *Carried, o *op.Op) error {
	b := &o.Body
	switch o.Kind {
	case op.KindGrant:
		return ix.grant(pos, c, o)
	case op.KindExtend:
		e, err := ix.era(b.Extend.Era)
		if err != nil {
			return err
		}
		c.Target = uint32(e)
		ix.eras.add(uint32(e), Event{Op: pos, Kind: EvExtend, Value: b.Extend.Term})
	case op.KindRevokeEra:
		e, err := ix.era(b.RevokeEra.Era)
		if err != nil {
			return err
		}
		c.Target = uint32(e)
		ix.eras.add(uint32(e), Event{Op: pos, Kind: EvRevoke})
	case op.KindRevokeSubject:
		k, ok := ix.st.KeyByID(b.RevokeSubject.Subject)
		if !ok || ix.st.Key(k).Role != state.RoleSubject || ix.st.Subject(k) != k {
			return ErrOpRef
		}
		c.Target = uint32(k)
		ix.subjects.add(uint32(k), Event{Op: pos, Kind: EvRevoke})
	case op.KindRotate:
		if c.Subject == state.NoKey {
			return ErrOpAuthor
		}
		k, err := ix.introduce(b.Rotate.New.ID(), state.RoleSubject, uint32(c.Subject), pos)
		if err != nil {
			return err
		}
		c.Target = uint32(k)
		ix.subjects.add(uint32(c.Subject), Event{Op: pos, Kind: EvRotate, Aux: uint32(k)})
	case op.KindEnroll:
		return ix.enroll(pos, c, o)
	case op.KindInvite:
		if err := ix.created(c, o, state.FactInvite); err != nil {
			return err
		}
		if _, err := ix.introduce(b.Invite.Key.ID(), state.RoleInvite, c.First, pos); err != nil {
			return err
		}
		ix.createFacts(pos, c, state.NoFact)
	case op.KindPool:
		if err := ix.created(c, o, state.FactPool); err != nil {
			return err
		}
		if _, err := ix.introduce(b.Pool.Key.ID(), state.RolePool, c.First, pos); err != nil {
			return err
		}
		ix.createFacts(pos, c, state.NoFact)
	case op.KindAssert:
		if err := ix.created(c, o, state.FactTag, state.FactAllow, state.FactRoute); err != nil {
			return err
		}
		ix.createFacts(pos, c, state.NoFact)
	case op.KindRetract:
		for r := b.Retract.Facts.Cursor(); r.Next(); {
			f, err := ix.fact(r.FactRef())
			if err != nil {
				return err
			}
			ix.refs = append(ix.refs, uint32(f))
		}
		c.Hi = uint32(len(ix.refs))
	case op.KindRetire:
		f, err := ix.fact(b.Retire.Node)
		if err != nil {
			return err
		}
		c.Target = uint32(f)
	case op.KindAdopt:
		return ix.adopt(pos, c, &b.Adopt)
	case op.KindRootKeys:
		return ix.rootKeys(pos, &b.RootKeys)
	case op.KindAnchorSet:
		return ix.anchorSet(pos, c.Height, &b.AnchorSet)
	default:
		return ErrOpKind
	}
	return nil
}

func (ix *Index) grant(pos uint32, c *Carried, o *op.Op) error {
	g := &o.Body.Grant
	e, err := ix.era(op.EraRef{Author: o.Author, Counter: o.Counter})
	if err != nil {
		return err
	}
	id := g.Subject.ID()
	k, ok := ix.st.KeyByID(id)
	if !ok || ix.st.Key(k).Role != state.RoleSubject {
		return ErrOpRef
	}
	subject := ix.st.Subject(k)
	if g.Label != nil {
		if _, err := ix.introduce(id, state.RoleSubject, uint32(k), pos); err != nil {
			return err
		}
	}
	c.First, c.N, c.Target = uint32(e), 1, uint32(subject)
	ix.eras.add(uint32(e), Event{Op: pos, Kind: EvCreate, Ref: uint32(c.Era), Aux: uint32(subject), Value: g.Term})
	ix.subjects.add(uint32(subject), Event{Op: pos, Kind: EvCreate, Ref: uint32(e), Aux: uint32(k)})
	return nil
}

func (ix *Index) enroll(pos uint32, c *Carried, o *op.Op) error {
	b := &o.Body.Enroll
	if err := ix.created(c, o, state.FactNode); err != nil {
		return err
	}
	if _, err := ix.introduce(b.Node.ID(), state.RoleNode, c.First, pos); err != nil {
		return err
	}
	if _, err := ix.introduce(op.WireGuardID(&b.WireGuard), state.RoleWireGuard, c.First, pos); err != nil {
		return err
	}
	invite := state.NoFact
	if b.ByInvite {
		invite = state.FID(ix.st.Key(c.Author).Owner)
	} else if b.HasReplace {
		f, err := ix.fact(b.Replace.Node)
		if err != nil {
			return err
		}
		c.Target = uint32(f)
	}
	ix.createFacts(pos, c, invite)
	return nil
}

func (ix *Index) adopt(pos uint32, c *Carried, b *op.Adopt) error {
	for r := b.Eras.Cursor(); r.Next(); {
		e, err := ix.era(r.EraRef())
		if err != nil {
			return err
		}
		ix.refs = append(ix.refs, uint32(e))
		ix.eras.add(uint32(e), Event{Op: pos, Kind: EvAdopt, Ref: uint32(c.Era)})
	}
	c.Mid = uint32(len(ix.refs))
	for r := b.Facts.Cursor(); r.Next(); {
		f, err := ix.fact(r.FactRef())
		if err != nil {
			return err
		}
		ix.refs = append(ix.refs, uint32(f))
		ix.facts.add(uint32(f), Event{Op: pos, Kind: EvAdopt, Ref: uint32(c.Era)})
	}
	c.Hi = uint32(len(ix.refs))
	return nil
}
