package snapshot

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash/maphash"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

var ErrSource = errors.New("snapshot: the operation source is not the same on every pass")

type Source interface {
	Ops(yield func(Entry) bool) error
}

type Input struct {
	State       *state.State
	Height      uint64
	Time        uint64
	AnchorsPrev op.Anchors
	Genesis     []byte
	Regenesis   []RegenEntry
	Source      Source
}

type Builder struct {
	ix       Index
	cl       closure
	ctl      Control
	env      op.Envelope
	lim      op.Limits
	c        *Control
	indexOne func(Entry) bool
	pageOne  func(Entry) bool
	err      error
	height   uint64
	seq      int
	seqs     int
	seed     maphash.Seed
	seeded   bool
	sums     []uint64
	bySeq    []uint32
	arena    []byte
	held     []uint32
	at       []Entry
	tk       Taker
	w        PageWriter
}

func Build(in *Input, p *Params) (FileV2, error) {
	var b Builder
	return b.Build(in, p)
}

func (b *Builder) Build(in *Input, p *Params) (FileV2, error) {
	if err := p.Validate(); err != nil {
		return FileV2{}, err
	}
	bounds := Bounds{Height: in.Height, Time: in.Time}
	if err := b.carry(in, bounds); err != nil {
		return FileV2{}, err
	}
	pages, err := b.pages(in, p, bounds)
	if err != nil {
		return FileV2{}, err
	}
	meta := b.tk.Meta(in.State, p.ChunkLog)
	chunks := make([][]byte, meta.Chunks())
	for i := range chunks {
		chunks[i] = AppendChunk(nil, in.State, &meta, i)
	}
	app, err := meta.AppHash()
	if err != nil {
		return FileV2{}, err
	}
	head := Head{ChainID: bytes.Clone(in.State.ChainID()), Regenesis: uint64(len(in.Regenesis)), Height: in.Height, Time: in.Time,
		AppHash: app, AnchorsPrev: in.AnchorsPrev}
	return NewFileV2(head, meta, chunks, b.ctl, pages, p)
}

func (b *Builder) carry(in *Input, bounds Bounds) error {
	b.ctl = Control{GenesisHash: sha256.Sum256(in.Genesis), Genesis: in.Genesis, Regenesis: in.Regenesis}
	if err := b.index(in, &b.ctl, bounds); err != nil {
		return err
	}
	b.cl.reset(&b.ix, in.State)
	b.cl.checked(in.Time)
	b.cl.run()
	return nil
}

func (b *Builder) index(in *Input, c *Control, bounds Bounds) error {
	if err := b.ix.begin(in.State, c, nil, bounds); err != nil {
		return err
	}
	if b.indexOne == nil {
		b.indexOne, b.pageOne = b.indexEntry, b.pageEntry
		b.seed = maphash.MakeSeed()
	}
	b.lim, b.c = in.State.Params().Limits, c
	b.seqs, b.height, b.err, b.arena, b.sums = 0, 0, nil, b.arena[:0], b.sums[:0]
	serr := in.Source.Ops(b.indexOne)
	b.c = nil
	if b.err != nil {
		return b.err
	}
	if serr != nil {
		return serr
	}
	return b.ix.end()
}

func (b *Builder) indexEntry(e Entry) bool {
	if b.err != nil {
		return false
	}
	seq := uint32(b.seqs)
	b.seqs++
	b.sums = append(b.sums, maphash.Bytes(b.seed, e.Tx))
	if e.Height != b.height {
		if b.err = b.ix.flushHeight(); b.err != nil {
			return false
		}
		b.height, b.arena = e.Height, b.arena[:0]
	}
	if root, _, err := op.PeekRoot(e.Tx); err == nil && root {
		if err := b.env.Decode(e.Tx, &b.lim); err != nil {
			b.err = &OpError{Op: seq, Height: e.Height, Err: fmt.Errorf("%w: %w", ErrOpDecode, err)}
			return false
		}
		if control(b.env.Op.Kind) {
			b.c.Ops = append(b.c.Ops, Entry{Height: e.Height, Time: e.Time, Tx: bytes.Clone(e.Tx)})
			return true
		}
	}
	at := len(b.arena)
	b.arena = append(b.arena, e.Tx...)
	e.Tx = b.arena[at:len(b.arena):len(b.arena)]
	b.err = b.ix.feed(e, 0, seq)
	return b.err == nil
}

func (b *Builder) pages(in *Input, p *Params, bounds Bounds) ([][]byte, error) {
	ix := &b.ix
	b.bySeq = grow(b.bySeq, b.seqs)
	for i := range b.bySeq {
		b.bySeq[i] = NoOp
	}
	for pos := range uint32(ix.Len()) {
		if o := ix.Op(pos); o.Part != ControlPart && b.cl.carried.has(pos) {
			b.bySeq[o.Off] = pos
		}
	}
	b.w.Reset(p, bounds)
	b.held, b.at, b.arena = b.held[:0], b.at[:0], b.arena[:0]
	b.seq, b.height, b.err = 0, 0, nil
	err := in.Source.Ops(b.pageOne)
	if b.err != nil {
		err = b.err
	}
	if err == nil && b.seq != len(b.bySeq) {
		err = ErrSource
	}
	if err == nil {
		err = b.flush()
	}
	if err != nil {
		return nil, err
	}
	return b.w.Pages(), nil
}

func (b *Builder) pageEntry(e Entry) bool {
	if b.err != nil {
		return false
	}
	if b.seq == len(b.bySeq) {
		b.err = ErrSource
		return false
	}
	if maphash.Bytes(b.seed, e.Tx) != b.sums[b.seq] {
		b.err = ErrSource
		return false
	}
	pos := b.bySeq[b.seq]
	b.seq++
	if e.Height != b.height {
		if b.err = b.flush(); b.err != nil {
			return false
		}
		b.height = e.Height
	}
	if pos == NoOp {
		return true
	}
	if o := b.ix.Op(pos); o.Height != e.Height || o.Time != e.Time || int(o.Len) != len(e.Tx) {
		b.err = ErrSource
		return false
	}
	at := len(b.arena)
	b.arena = append(b.arena, e.Tx...)
	b.held = append(b.held, pos)
	b.at = append(b.at, Entry{Height: e.Height, Time: e.Time, Tx: b.arena[at:len(b.arena):len(b.arena)]})
	return true
}

func (b *Builder) flush() error {
	for pass := range 2 {
		for i, pos := range b.held {
			if b.ix.Op(pos).Kind.IsRevoke() != (pass == 0) {
				continue
			}
			if err := b.w.Add(b.at[i]); err != nil {
				return err
			}
		}
	}
	b.held, b.at, b.arena = b.held[:0], b.at[:0], b.arena[:0]
	return nil
}
