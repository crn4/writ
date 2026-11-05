package snapshot

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const (
	FileVersionV1  = fileVersion
	FileVersionV2  = 2
	manifestFields = 11
	maxHeight      = 1 << 62
	manifestDomain = "writ/snapshot/v2\x00"
	partDomain     = "writ/snapshot/part\x00"
)

var (
	ErrVersion  = errors.New("snapshot: unknown file version")
	ErrManifest = errors.New("snapshot: malformed manifest")
	ErrLimit    = errors.New("snapshot: a parsing limit is exceeded")
)

type PartKind uint8

const (
	PartMeta PartKind = iota
	PartChunk
	PartControl
	PartPage
)

type Bounds struct {
	Height uint64
	Time   uint64
}

type Head struct {
	ChainID     []byte
	Regenesis   uint64
	Height      uint64
	Time        uint64
	AppHash     [sha256.Size]byte
	AnchorsPrev op.Anchors
}

type Manifest struct {
	Head
	MetaHash   [sha256.Size]byte
	PartHashes [][sha256.Size]byte
	OpsCount   uint64
	Counts     [state.Sections]uint32
}

func (h *Head) Bounds() Bounds {
	return Bounds{Height: h.Height, Time: h.Time}
}

func (m *Manifest) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, manifestFields)
	dst = codec.AppendUint(dst, FileVersionV2)
	dst = codec.AppendBytes(dst, m.ChainID)
	dst = codec.AppendUint(dst, m.Regenesis)
	dst = codec.AppendUint(dst, m.Height)
	dst = codec.AppendUint(dst, m.Time)
	dst = codec.AppendBytes(dst, m.AppHash[:])
	dst = codec.AppendBytes(dst, m.MetaHash[:])
	dst = m.AnchorsPrev.Append(dst)
	dst = codec.AppendArray(dst, uint64(len(m.PartHashes)))
	for i := range m.PartHashes {
		dst = codec.AppendBytes(dst, m.PartHashes[i][:])
	}
	dst = codec.AppendUint(dst, m.OpsCount)
	dst = codec.AppendArray(dst, uint64(state.Sections))
	for _, c := range m.Counts {
		dst = codec.AppendUint(dst, uint64(c))
	}
	return dst
}

func (m *Manifest) Hash() [sha256.Size]byte {
	return ManifestHash(m.Append(nil))
}

func ManifestHash(b []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(manifestDomain))
	h.Write(b)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

func anchorLimits(p *Params) op.Limits {
	return op.Limits{MaxList: p.MaxAnchors, MaxPathDepth: 1}
}

func DecodeManifest(b []byte, p *Params) (Manifest, error) {
	var m Manifest
	if len(b) > p.MaxManifestBytes {
		return m, ErrLimit
	}
	if err := m.decode(b, p); err != nil {
		if errors.Is(err, ErrLimit) {
			return Manifest{}, err
		}
		return Manifest{}, fmt.Errorf("%w: %w", ErrManifest, err)
	}
	return m, nil
}

func (m *Manifest) decode(b []byte, p *Params) error {
	d := codec.NewDecoder(b)
	fields, err := d.Array()
	if err != nil {
		return err
	}
	v, err := d.Uint()
	if err != nil {
		return err
	}
	if v != FileVersionV2 {
		return ErrVersion
	}
	if fields != manifestFields {
		return codec.ErrLength
	}
	if m.ChainID, err = d.Bytes(); err != nil {
		return err
	}
	if len(m.ChainID) == 0 || len(m.ChainID) > op.MaxChainID {
		return codec.ErrLength
	}
	if m.Regenesis, err = d.Uint(); err != nil {
		return err
	}
	if m.Height, err = d.Uint(); err != nil {
		return err
	}
	if m.Height == 0 || m.Height > maxHeight {
		return codec.ErrRange
	}
	if m.Time, err = d.Uint(); err != nil {
		return err
	}
	if m.Time == 0 {
		return codec.ErrRange
	}
	if err := d.FixedBytes(m.AppHash[:]); err != nil {
		return err
	}
	if err := d.FixedBytes(m.MetaHash[:]); err != nil {
		return err
	}
	lim := anchorLimits(p)
	if m.AnchorsPrev, err = op.DecodeAnchors(&d, &lim); err != nil {
		return err
	}
	if m.AnchorsPrev.Len() == 0 {
		return codec.ErrLength
	}
	n, err := d.Array()
	if err != nil {
		return err
	}
	if n > p.MaxParts {
		return ErrLimit
	}
	if n < 3 {
		return codec.ErrLength
	}
	m.PartHashes = make([][sha256.Size]byte, n)
	for i := range m.PartHashes {
		if err := d.FixedBytes(m.PartHashes[i][:]); err != nil {
			return err
		}
	}
	if m.OpsCount, err = d.Uint(); err != nil {
		return err
	}
	if m.OpsCount > uint64(p.MaxOps) {
		return ErrLimit
	}
	if err := d.ArrayOf(int(state.Sections)); err != nil {
		return err
	}
	for i := range m.Counts {
		if m.Counts[i], err = d.Uint32(); err != nil {
			return err
		}
	}
	if m.Counts[state.SectionControl] != 1 {
		return codec.ErrRange
	}
	return d.Done()
}

type partHasher struct {
	h   hash.Hash
	sum [sha256.Size]byte
	pre [len(partDomain) + 5]byte
}

func newPartHasher() *partHasher {
	ph := &partHasher{h: sha256.New()}
	copy(ph.pre[:], partDomain)
	return ph
}

func (ph *partHasher) hash(kind PartKind, index int, b []byte) [sha256.Size]byte {
	ph.pre[len(partDomain)] = byte(kind)
	binary.BigEndian.PutUint32(ph.pre[len(partDomain)+1:], uint32(index))
	ph.h.Reset()
	ph.h.Write(ph.pre[:])
	ph.h.Write(b)
	ph.h.Sum(ph.sum[:0])
	return ph.sum
}

func PartHash(kind PartKind, index int, b []byte) [sha256.Size]byte {
	return newPartHasher().hash(kind, index, b)
}

func FileVersion(b []byte) (uint64, error) {
	d := codec.NewDecoder(b)
	if _, err := d.Array(); err != nil {
		return 0, ErrVersion
	}
	v, err := d.Uint()
	if err != nil || (v != FileVersionV1 && v != FileVersionV2) {
		return 0, ErrVersion
	}
	return v, nil
}
