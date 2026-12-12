package follow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/block"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/snapstart"
)

var (
	ErrRoot        = errors.New("follow: the anchors signed another block at the trusted height")
	ErrPending     = errors.New("follow: the ledger has not reached the trusted block")
	ErrAnotherRoot = errors.New("follow: a source gave another block at the trusted height")
)

type Trust struct {
	Height int64
	Hash   [block.HashSize]byte
}

type Through = snapstart.Through

type Standing uint8

const (
	Pending Standing = iota
	Trusted
	Refused
)

type verdict struct {
	standing Standing
	refusal  error
}

type sourceSet struct {
	sources []Through
	tips    []Tip
}

type Pinned struct {
	base     func() uint64
	f        *replay
	sources  []Through
	tips     []Tip
	pending  atomic.Pointer[sourceSet]
	moved    func()
	next     int
	root     Trust
	verdict  atomic.Pointer[verdict]
	spoiled  bool
	conflict []bool
	reached  *block.Header
	last     Trust
	lastTime uint64
	log      *slog.Logger
	ignored  atomic.Uint64
	witness  time.Duration
}

type aim uint8

const (
	aimExact aim = iota
	aimRoot
	aimOpen
)

func NewPinned(l *ledger.Ledger, root Trust, sources []Through, now func() time.Time, trust, drift time.Duration) (*Pinned, error) {
	if l == nil || root.Height < 1 || root.Height > 1<<62 || len(sources) == 0 || now == nil || trust <= 0 || drift <= 0 {
		return nil, ErrConfig
	}
	f := &replay{l: l, now: now, trust: trust, drift: drift, chainID: bytes.Clone(l.State().Control().ChainID)}
	p := &Pinned{f: f, sources: sources, next: first(len(sources)), root: root, log: slog.New(slog.DiscardHandler)}
	p.verdict.Store(&verdict{})
	if int64(l.Height()) == root.Height {
		p.last, p.lastTime = root, l.Time()
	}
	if int64(l.Height()) >= root.Height {
		p.verdict.Store(&verdict{standing: Trusted})
	}
	return p, nil
}

func (p *Pinned) SetSources(sources []Through, tips []Tip) error {
	if len(sources) == 0 {
		return ErrConfig
	}
	p.pending.Store(&sourceSet{sources: sources, tips: tips})
	return nil
}

func (p *Pinned) swap() {
	s := p.pending.Swap(nil)
	if s == nil {
		return
	}
	p.sources, p.tips = s.sources, s.tips
	p.next %= len(p.sources)
}

func (p *Pinned) Tips() []Tip {
	p.swap()
	return p.tips
}

func (p *Pinned) SetMoved(moved func()) {
	p.moved = moved
}

func (p *Pinned) SetBase(base func() uint64) {
	p.base = base
}

func (p *Pinned) SetLive(live func() bool) {
	p.f.live = live
}

func (p *Pinned) Ledger() *ledger.Ledger { return p.f.l }

func (p *Pinned) SetLog(log *slog.Logger) {
	if log != nil {
		p.log = log
	}
}

func (p *Pinned) Conflicts() uint64 { return p.ignored.Load() }

func (p *Pinned) Last() Trust { return p.last }

func (p *Pinned) Standing() (Standing, error) {
	v := p.verdict.Load()
	return v.standing, v.refusal
}

func (p *Pinned) HeaderCheck(timeout time.Duration) fresh.HeaderCheck {
	return func(height uint64, hash [32]byte) (fresh.Head, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return p.Head(ctx, height, hash)
	}
}

func (p *Pinned) Head(ctx context.Context, height uint64, hash [32]byte) (fresh.Head, error) {
	if height == 0 || height > 1<<62 {
		return fresh.Head{}, ErrBlock
	}
	p.swap()
	if err := p.trusted(ctx); err != nil {
		return fresh.Head{}, err
	}
	to := Trust{Height: int64(height), Hash: hash}
	if to == p.last {
		return fresh.Head{Height: height, Time: p.lastTime}, nil
	}
	var top *block.Header
	var err error
	ahead := to.Height > int64(p.f.l.Height())
	if !ahead {
		top, err = p.behind(ctx, &to)
	} else {
		p.f.head = nil
		p.f.since = p.open()
		top, err = p.reach(ctx, p.f.l, to, aimExact)
		p.f.since = 0
	}
	if err != nil {
		if Fatal(err) {
			return fresh.Head{}, p.refuse(err)
		}
		return fresh.Head{}, err
	}
	if to.Height < int64(p.f.l.Height()) {
		return fresh.Head{Height: height, Time: uint64(top.Time.Seconds)}, nil
	}
	if to.Height == p.last.Height || ahead && p.disputed(ctx, &to) {
		return fresh.Head{}, p.refuse(ErrConflict)
	}
	p.last, p.lastTime = to, uint64(top.Time.Seconds)
	return fresh.Head{Height: height, Time: p.lastTime}, nil
}

func (p *Pinned) behind(ctx context.Context, to *Trust) (*block.Header, error) {
	err := ErrBlock
	for range p.sources {
		var top *block.Header
		if top, err = p.f.known(ctx, p.sources[p.next], p.f.l, to); err == nil || errors.Is(err, ErrBlock) {
			return top, err
		}
		p.next = (p.next + 1) % len(p.sources)
	}
	return nil, err
}

func (f *replay) known(ctx context.Context, s Through, l *ledger.Ledger, to *Trust) (*block.Header, error) {
	if _, ok := f.validators(l, to.Height-2); !ok {
		return nil, ErrBlock
	}
	p, err := s.Through(ctx, to.Height-1, to.Height)
	if err != nil {
		return nil, err
	}
	if p.Last != to.Height || len(p.Blocks) != 1 || p.Blocks[0].Header.Height != to.Height {
		return nil, ErrSource
	}
	d := &p.Blocks[0]
	h := &d.Header
	if hash, ok := h.Hash(); !ok || hash != to.Hash {
		return nil, ErrSource
	}
	if !f.signed(l, d) {
		return nil, ErrSource
	}
	next, ok := f.validators(l, to.Height-1)
	if !ok || !next.Names(h.NextValidators) {
		return nil, ErrSource
	}
	if data := block.DataHash(d.Txs); !bytes.Equal(data[:], h.Data) {
		return nil, ErrSource
	}
	if t := h.Time.Seconds; t <= 0 || uint64(t) > l.Time() {
		return nil, ErrSource
	}
	if err := f.ahead(h.Time); err != nil {
		return nil, err
	}
	if own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {
		return nil, ErrBlock
	}
	return h, nil
}

func (p *Pinned) refuse(err error) error {
	p.verdict.Store(&verdict{standing: Refused, refusal: err})
	return err
}

func (p *Pinned) since() uint64 {
	base := p.f.l.Time()
	if p.base != nil {
		base = max(base, p.base())
	}
	return base
}

func (p *Pinned) open() uint64 {
	if p.f.live == nil || p.base == nil || p.f.live() {
		return 0
	}
	return p.base()
}

func (p *Pinned) aged() error {
	if p.f.now().Sub(time.Unix(int64(p.since()), 0)) >= p.f.trust {
		return p.refuse(ErrOld)
	}
	return nil
}

func (p *Pinned) trusted(ctx context.Context) error {
	switch v := p.verdict.Load(); v.standing {
	case Refused:
		return v.refusal
	case Trusted:
		return p.aged()
	}
	if p.reached == nil {
		top, err := p.climb(ctx)
		if err != nil {
			return err
		}
		if p.f.now().Sub(time.Unix(top.Time.Seconds, 0)) >= p.f.trust {
			p.drop()
			return p.refuse(ErrExpired)
		}
		p.reached = top
	}
	if err := p.f.l.Promote(p.f.catch); err != nil {
		return err
	}
	p.f.catch = nil
	p.last, p.lastTime = p.root, uint64(p.reached.Time.Seconds)
	p.verdict.Store(&verdict{standing: Trusted})
	return nil
}

func (p *Pinned) climb(ctx context.Context) (*block.Header, error) {
	var err error
	p.conflict = slices.Grow(p.conflict[:0], len(p.sources))[:len(p.sources)]
	clear(p.conflict)
	for range p.sources {
		if p.f.catch == nil {
			c, cerr := p.f.l.CatchUp()
			if cerr != nil {
				return nil, cerr
			}
			p.f.catch, p.spoiled = c, false
		}
		var top *block.Header
		top, err = p.reach(ctx, p.f.catch, p.root, aimRoot)
		switch {
		case err == nil:
			return top, nil
		case errors.Is(err, ledger.ErrBroken):
			p.drop()
			return nil, p.refuse(err)
		case !errors.Is(err, ErrRoot):
			if p.spoiled {
				p.drop()
			}
			return nil, p.unreached(err)
		}
		p.conflict[p.next] = true
		p.ignored.Add(1)
		p.log.Warn("a source gave another block at the trusted height, signed by the replayed anchor set",
			"height", p.root.Height, "source", p.next)
		p.drop()
		p.next = (p.next + 1) % len(p.sources)
	}
	if slices.Contains(p.conflict, false) {
		return nil, p.unreached(err)
	}
	return nil, p.refuse(err)
}

func (p *Pinned) unreached(err error) error {
	if slices.Contains(p.conflict, true) {
		return fmt.Errorf("%w: %w: %v", ErrPending, ErrAnotherRoot, err)
	}
	return fmt.Errorf("%w: %w", ErrPending, err)
}

func (p *Pinned) drop() {
	if p.f.catch != nil {
		p.f.catch.Discard()
		p.f.catch = nil
	}
}

func (p *Pinned) reach(ctx context.Context, l *ledger.Ledger, to Trust, a aim) (*block.Header, error) {
	var last, served, gone error
	withheld, below := 0, 0
	for tries := 0; tries < len(p.sources); {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, top, err := p.f.through(ctx, p.sources[p.next], l, &to, a)
		if err == nil && top != nil {
			return top, nil
		}
		if a == aimRoot && errors.Is(err, ErrDiverged) {
			err = fmt.Errorf("%w: %v", ErrWithheld, err)
		}
		if a == aimRoot && errors.Is(err, ErrWithheld) {
			p.spoiled = true
		}
		if Fatal(err) {
			return nil, err
		}
		if err == nil {
			tries, withheld, below = 0, 0, 0
			continue
		}
		last = err
		if errors.Is(err, ErrBelowBase) {
			gone = err
		} else if !silent(err) {
			served = err
		}
		p.next = (p.next + 1) % len(p.sources)
		if n > 0 {
			tries, withheld, below = 0, 0, 0
			continue
		}
		tries++
		if errors.Is(err, ErrWithheld) {
			withheld++
		}
		if errors.Is(err, ErrBelowBase) {
			below++
		}
	}
	if withheld == len(p.sources) && a != aimRoot {
		return nil, fmt.Errorf("%w: %w", ErrDiverged, last)
	}
	if below < len(p.sources) && served != nil {
		return nil, served
	}
	if gone != nil {
		return nil, gone
	}
	return nil, last
}

func (f *replay) through(ctx context.Context, s Through, l *ledger.Ledger, to *Trust, a aim) (int, *block.Header, error) {
	from := int64(l.Height())
	p, err := s.Through(ctx, from, to.Height)
	if err != nil {
		return 0, nil, err
	}
	if p.Last > to.Height || p.Last <= from {
		return 0, nil, ErrSource
	}
	body := p.Blocks
	ceiling := block.Header{Height: to.Height, Time: block.Time{Seconds: block.MaxSeconds}}
	var top *Delivered
	var hash [block.HashSize]byte
	want := to.Hash
	if p.Last == to.Height {
		if len(body) == 0 || body[len(body)-1].Header.Height != to.Height {
			return 0, nil, ErrSource
		}
		top = &body[len(body)-1]
		var ok bool
		if hash, ok = top.Header.Hash(); !ok {
			return 0, nil, ErrSource
		}
		if a == aimOpen {
			want = hash
		}
		if hash != want && a == aimExact {
			return 0, nil, ErrSource
		}
		if hash != want || len(top.Txs) == 0 {
			body = body[:len(body)-1]
		}
		ceiling = top.Header
	} else if len(body) == 0 {
		return 0, nil, ErrSource
	}
	n, prev, err := f.apply(l, body, &ceiling, &hash, p.Last)
	if err != nil || top == nil {
		return n, nil, err
	}
	if hash != want {
		if f.signed(l, top) {
			return n, nil, ErrRoot
		}
		return n, nil, ErrSource
	}
	if len(top.Txs) == 0 {
		if err := f.check(l, top, &ceiling, &hash, to.Height, prev); err != nil {
			return n, nil, err
		}
		if err := f.tick(l, &top.Header); err != nil {
			return n, nil, err
		}
	}
	return n, &top.Header, nil
}

func (f *replay) signed(l *ledger.Ledger, d *Delivered) bool {
	vals, ok := f.validators(l, d.Header.Height-2)
	if !ok {
		return false
	}
	_, err := block.VerifySigned(f.chainID, &d.Header, &d.Commit, vals)
	return err == nil
}
