package snapshot

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/merkle"
	"github.com/crn4/writ/state"
)

const MaxChunkLog = 14

var (
	ErrMeta  = errors.New("snapshot: metadata does not match the AppHash")
	ErrChunk = errors.New("snapshot: chunk does not match its root")
	ErrOrder = errors.New("snapshot: chunk out of order")
	ErrState = errors.New("snapshot: restored state does not match the AppHash")
)

type Meta struct {
	ChunkLog uint8
	Counts   [state.Sections]uint32
	Roots    []merkle.Hash
}

func sectionChunks(count uint32, log uint8) int {
	return int((uint64(count) + 1<<log - 1) >> log)
}

func (m *Meta) Chunks() int {
	n := 0
	for sec := range state.Sections {
		n += sectionChunks(m.Counts[sec], m.ChunkLog)
	}
	return n
}

func (m *Meta) Chunk(i int) (state.Section, uint32, uint32) {
	for sec := range state.Sections {
		n := sectionChunks(m.Counts[sec], m.ChunkLog)
		if i < n {
			lo := uint32(i) << m.ChunkLog
			return sec, lo, min(lo+1<<m.ChunkLog, m.Counts[sec])
		}
		i -= n
	}
	return state.Sections, 0, 0
}

func (m *Meta) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 3)
	dst = codec.AppendUint(dst, uint64(m.ChunkLog))
	dst = codec.AppendArray(dst, uint64(state.Sections))
	for _, c := range m.Counts {
		dst = codec.AppendUint(dst, uint64(c))
	}
	dst = codec.AppendArray(dst, uint64(len(m.Roots)))
	for i := range m.Roots {
		dst = codec.AppendBytes(dst, m.Roots[i][:])
	}
	return dst
}

func DecodeMeta(b []byte) (Meta, error) {
	var m Meta
	d := codec.NewDecoder(b)
	if err := d.ArrayOf(3); err != nil {
		return m, err
	}
	log, err := d.Uint()
	if err != nil {
		return m, err
	}
	if log > MaxChunkLog {
		return m, ErrMeta
	}
	m.ChunkLog = uint8(log)
	if err := d.ArrayOf(int(state.Sections)); err != nil {
		return m, err
	}
	for i := range m.Counts {
		if m.Counts[i], err = d.Uint32(); err != nil {
			return m, err
		}
	}
	n, err := d.Array()
	if err != nil {
		return m, err
	}
	if n != m.Chunks() {
		return m, ErrMeta
	}
	m.Roots = make([]merkle.Hash, n)
	for i := range m.Roots {
		if err := d.FixedBytes(m.Roots[i][:]); err != nil {
			return m, err
		}
	}
	return m, d.Done()
}

func (m *Meta) AppHash() ([sha256.Size]byte, error) {
	if m.ChunkLog > MaxChunkLog || m.Counts[state.SectionControl] != 1 || len(m.Roots) != m.Chunks() {
		return [sha256.Size]byte{}, ErrMeta
	}
	var roots [state.Sections]merkle.Hash
	scratch := make([]merkle.Hash, 0, len(m.Roots))
	at := 0
	for sec := range state.Sections {
		n := sectionChunks(m.Counts[sec], m.ChunkLog)
		scratch = append(scratch[:0], m.Roots[at:at+n]...)
		roots[sec] = merkle.Collapse(scratch)
		at += n
	}
	return state.AppHashOf(&m.Counts, &roots), nil
}

type Taker struct {
	buf    []byte
	leaves []merkle.Hash
}

func (t *Taker) Meta(s *state.State, log uint8) Meta {
	m := Meta{ChunkLog: log}
	for sec := range state.Sections {
		m.Counts[sec] = uint32(s.SectionLen(sec))
	}
	m.Roots = make([]merkle.Hash, m.Chunks())
	for i := range m.Roots {
		sec, lo, hi := m.Chunk(i)
		t.leaves = t.leaves[:0]
		for id := lo; id < hi; id++ {
			t.buf = s.AppendRecord(state.AppendLeafPrefix(t.buf[:0], sec, id), sec, id)
			t.leaves = append(t.leaves, sha256.Sum256(t.buf))
		}
		m.Roots[i] = merkle.Collapse(t.leaves)
	}
	return m
}

func AppendChunk(dst []byte, s *state.State, m *Meta, i int) []byte {
	sec, lo, hi := m.Chunk(i)
	dst = codec.AppendArray(dst, uint64(hi-lo))
	for id := lo; id < hi; id++ {
		dst = s.AppendRecord(dst, sec, id)
	}
	return dst
}

type Restorer struct {
	meta    Meta
	appHash [sha256.Size]byte
	loader  *state.Loader
	next    int
	buf     []byte
	leaves  []merkle.Hash
}

func NewRestorer(m Meta, appHash [sha256.Size]byte) (*Restorer, error) {
	got, err := m.AppHash()
	if err != nil {
		return nil, err
	}
	if got != appHash {
		return nil, ErrMeta
	}
	return &Restorer{meta: m, appHash: appHash, loader: state.NewLoader()}, nil
}

func (r *Restorer) Next() int {
	return r.next
}

func (r *Restorer) Done() bool {
	return r.next == len(r.meta.Roots)
}

func (r *Restorer) Apply(i int, chunk []byte) error {
	if i != r.next || r.Done() || r.loader == nil {
		return ErrOrder
	}
	mark := r.loader.Mark()
	if err := r.apply(i, chunk); err != nil {
		r.loader.Truncate(mark)
		return err
	}
	r.next++
	return nil
}

func (r *Restorer) apply(i int, chunk []byte) error {
	sec, lo, hi := r.meta.Chunk(i)
	d := codec.NewDecoder(chunk)
	if err := d.ArrayOf(int(hi - lo)); err != nil {
		return fmt.Errorf("%w: %w", ErrChunk, err)
	}
	r.leaves = r.leaves[:0]
	for id := lo; id < hi; id++ {
		start := d.Offset()
		if err := r.loader.Add(sec, &d); err != nil {
			return fmt.Errorf("%w: record %d of section %d: %w", ErrChunk, id, sec, err)
		}
		r.buf = append(state.AppendLeafPrefix(r.buf[:0], sec, id), d.Since(start)...)
		r.leaves = append(r.leaves, sha256.Sum256(r.buf))
	}
	if d.Done() != nil || merkle.Collapse(r.leaves) != r.meta.Roots[i] {
		return ErrChunk
	}
	return nil
}

func (r *Restorer) Finish() (*state.State, error) {
	if !r.Done() || r.loader == nil {
		return nil, ErrOrder
	}
	s, err := r.loader.Finish()
	r.loader = nil
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrState, err)
	}
	if s.AppHash() != r.appHash {
		return nil, ErrState
	}
	return s, nil
}
