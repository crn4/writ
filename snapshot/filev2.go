package snapshot

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const fileV2Fields = 3

var (
	ErrPartHash = errors.New("snapshot: part does not match its hash")
	ErrParts    = errors.New("snapshot: parts do not match the manifest")
)

type FileV2 struct {
	Manifest Manifest
	Meta     Meta
	Control  Control
	Parts    [][]byte
}

func NewFileV2(head Head, meta Meta, chunks [][]byte, control Control, pages [][]byte, p *Params) (FileV2, error) {
	if len(chunks) != meta.Chunks() || len(meta.Roots) != len(chunks) {
		return FileV2{}, ErrParts
	}
	for i := range control.Regenesis {
		if control.Regenesis[i].Record == nil {
			return FileV2{}, ErrControl
		}
	}
	f := FileV2{Meta: meta, Control: control}
	f.Manifest.Head = head
	f.Manifest.Counts = meta.Counts
	metaBytes := meta.Append(nil)
	f.Parts = make([][]byte, 0, len(chunks)+len(pages)+2)
	f.Parts = append(f.Parts, metaBytes)
	f.Parts = append(f.Parts, chunks...)
	f.Parts = append(f.Parts, control.Append(nil))
	f.Parts = append(f.Parts, pages...)
	for _, page := range pages {
		d := codec.NewDecoder(page)
		n, err := d.Array()
		if err != nil {
			return FileV2{}, ErrPage
		}
		f.Manifest.OpsCount += uint64(n)
	}
	if len(f.Parts) > p.MaxParts {
		return FileV2{}, ErrLimit
	}
	f.Manifest.PartHashes = make([][sha256.Size]byte, len(f.Parts))
	if err := f.check(p, newPartHasher(), true); err != nil {
		return FileV2{}, err
	}
	if _, err := DecodeManifest(f.Manifest.Append(nil), p); err != nil {
		return FileV2{}, err
	}
	return f, nil
}

func (f *FileV2) State() (*state.State, error) {
	r, err := NewRestorer(f.Meta, f.Manifest.AppHash)
	if err != nil {
		return nil, err
	}
	for i, chunk := range f.Chunks() {
		if err := r.Apply(i, chunk); err != nil {
			return nil, err
		}
	}
	return r.Finish()
}

func AnchorsOf(st *state.State, set []state.Anchor) (op.Anchors, error) {
	items := make([]op.Anchor, 0, len(set))
	for _, a := range set {
		k := st.Key(a.Freshness)
		items = append(items, op.Anchor{Validator: a.Validator, Freshness: op.PubKey{Alg: k.Alg, Bytes: slices.Clone(k.Raw())},
			HasEndpoint: a.Endpoint.Port != 0, Endpoint: a.Endpoint})
	}
	return op.NewAnchors(items...)
}

func (f *FileV2) chunks() int {
	return f.Meta.Chunks()
}

func (f *FileV2) Kind(i int) PartKind {
	n := f.chunks()
	switch {
	case i == 0:
		return PartMeta
	case i <= n:
		return PartChunk
	case i == n+1:
		return PartControl
	}
	return PartPage
}

func (f *FileV2) Chunks() [][]byte {
	return f.Parts[1 : 1+f.chunks()]
}

func (f *FileV2) ControlPart() []byte {
	return f.Parts[1+f.chunks()]
}

func (f *FileV2) Pages() [][]byte {
	return f.Parts[2+f.chunks():]
}

func (f *FileV2) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, fileV2Fields)
	dst = codec.AppendUint(dst, FileVersionV2)
	dst = codec.AppendBytes(dst, f.Manifest.Append(nil))
	dst = codec.AppendArray(dst, uint64(len(f.Parts)))
	for _, b := range f.Parts {
		dst = codec.AppendBytes(dst, b)
	}
	return dst
}

func DecodeFileV2(b []byte, p *Params) (FileV2, error) {
	var f FileV2
	d := codec.NewDecoder(b)
	fields, err := d.Array()
	if err != nil {
		return f, ErrFile
	}
	v, err := d.Uint()
	if err != nil {
		return f, ErrFile
	}
	if v != FileVersionV2 {
		return f, ErrVersion
	}
	if fields != fileV2Fields {
		return f, ErrFile
	}
	mb, err := d.Bytes()
	if err != nil {
		return f, ErrFile
	}
	if f.Manifest, err = DecodeManifest(mb, p); err != nil {
		return FileV2{}, err
	}
	n, err := d.Array()
	if err != nil {
		return FileV2{}, ErrFile
	}
	if n != len(f.Manifest.PartHashes) {
		return FileV2{}, ErrParts
	}
	f.Parts = make([][]byte, n)
	for i := range f.Parts {
		if f.Parts[i], err = d.Bytes(); err != nil {
			return FileV2{}, ErrFile
		}
	}
	if d.Done() != nil {
		return FileV2{}, ErrFile
	}
	if err := f.check(p, newPartHasher(), false); err != nil {
		return FileV2{}, err
	}
	return f, nil
}

func (f *FileV2) part(ph *partHasher, kind PartKind, i int, fill bool) bool {
	h := ph.hash(kind, i, f.Parts[i])
	if fill {
		f.Manifest.PartHashes[i] = h
	}
	return h == f.Manifest.PartHashes[i]
}

func (f *FileV2) check(p *Params, ph *partHasher, fill bool) error {
	m := &f.Manifest
	metaBytes := f.Parts[0]
	if len(metaBytes) > p.MaxManifestBytes {
		return ErrLimit
	}
	if fill {
		m.MetaHash = sha256.Sum256(metaBytes)
	}
	if !f.part(ph, PartMeta, 0, fill) {
		return ErrPartHash
	}
	if sha256.Sum256(metaBytes) != m.MetaHash {
		return ErrPartHash
	}
	meta, err := DecodeMeta(metaBytes)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrParts, err)
	}
	f.Meta = meta
	if f.Meta.Counts != m.Counts {
		return ErrParts
	}
	if app, err := f.Meta.AppHash(); err != nil || app != m.AppHash {
		return ErrParts
	}
	chunks := f.chunks()
	if len(f.Parts) < chunks+2 {
		return ErrParts
	}
	for i := 1; i <= chunks; i++ {
		if len(f.Parts[i]) > p.ChunkBytes {
			return ErrLimit
		}
		if !f.part(ph, PartChunk, i, fill) {
			return ErrPartHash
		}
	}
	at := chunks + 1
	if len(f.Parts[at]) > p.MaxControlBytes {
		return ErrLimit
	}
	if !f.part(ph, PartControl, at, fill) {
		return ErrPartHash
	}
	c, err := DecodeControl(f.Parts[at], p, m.Bounds())
	if err != nil {
		return err
	}
	f.Control = c
	if uint64(len(f.Control.Regenesis)) != m.Regenesis {
		return ErrParts
	}
	if n := len(f.Control.Regenesis); n > 0 && string(f.Control.Regenesis[n-1].Record.ChainID) != string(m.ChainID) {
		return ErrParts
	}
	return f.checkPages(p, ph, at+1, fill)
}

func (f *FileV2) checkPages(p *Params, ph *partHasher, from int, fill bool) error {
	m := &f.Manifest
	ops := f.Control.Ops
	merged := sequence{bounds: m.Bounds()}
	next := 0
	var r PageReader
	r.Reset(p, m.Bounds())
	for i := from; i < len(f.Parts); i++ {
		if len(f.Parts[i]) > p.PageBytes {
			return ErrLimit
		}
		if !f.part(ph, PartPage, i, fill) {
			return ErrPartHash
		}
		if err := r.Open(f.Parts[i]); err != nil {
			return err
		}
		for e, ok := r.Next(); ok; e, ok = r.Next() {
			for ; next < len(ops) && ops[next].Height <= e.Height; next++ {
				if !merged.next(ops[next].Height, ops[next].Time) {
					return ErrSequence
				}
			}
			if !merged.next(e.Height, e.Time) {
				return ErrSequence
			}
		}
		if r.Err() != nil {
			return r.Err()
		}
	}
	for ; next < len(ops); next++ {
		if !merged.next(ops[next].Height, ops[next].Time) {
			return ErrSequence
		}
	}
	if r.Count() != m.OpsCount {
		return ErrParts
	}
	return nil
}

func DecodeHead(b []byte, p *Params) (Manifest, error) {
	d := codec.NewDecoder(b)
	fields, err := d.Array()
	if err != nil {
		return Manifest{}, ErrFile
	}
	v, err := d.Uint()
	if err != nil {
		return Manifest{}, ErrFile
	}
	if v != FileVersionV2 {
		return Manifest{}, ErrVersion
	}
	if fields != fileV2Fields {
		return Manifest{}, ErrFile
	}
	mb, err := d.Bytes()
	if err != nil {
		return Manifest{}, ErrFile
	}
	return DecodeManifest(mb, p)
}
