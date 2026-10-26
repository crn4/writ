package snapshot

import (
	"crypto/sha256"
	"errors"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/state"
)

const fileVersion = 1

var ErrFile = errors.New("snapshot: file is damaged")

type File struct {
	Height  uint64
	Time    uint64
	AppHash [sha256.Size]byte
	Meta    Meta
	Chunks  [][]byte
}

func (t *Taker) File(st *state.State, height, time uint64, chunkLog uint8, maxChunk int) File {
	for {
		m := t.Meta(st, chunkLog)
		chunks := make([][]byte, len(m.Roots))
		fits := true
		for i := range m.Roots {
			chunks[i] = AppendChunk(nil, st, &m, i)
			fits = fits && len(chunks[i]) <= maxChunk
		}
		if fits || chunkLog == 0 {
			return File{Height: height, Time: time, AppHash: st.AppHash(), Meta: m, Chunks: chunks}
		}
		chunkLog--
	}
}

func (f *File) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 6)
	dst = codec.AppendUint(dst, fileVersion)
	dst = codec.AppendUint(dst, f.Height)
	dst = codec.AppendUint(dst, f.Time)
	dst = codec.AppendBytes(dst, f.AppHash[:])
	dst = codec.AppendBytes(dst, f.Meta.Append(nil))
	dst = codec.AppendArray(dst, uint64(len(f.Chunks)))
	for _, c := range f.Chunks {
		dst = codec.AppendBytes(dst, c)
	}
	return dst
}

func DecodeFile(b []byte) (File, error) {
	var f File
	d := codec.NewDecoder(b)
	if d.ArrayOf(6) != nil {
		return f, ErrFile
	}
	v, err := d.Uint()
	if err != nil || v != fileVersion {
		return f, ErrFile
	}
	if f.Height, err = d.Uint(); err != nil || f.Height > 1<<62 {
		return f, ErrFile
	}
	if f.Time, err = d.Uint(); err != nil {
		return f, ErrFile
	}
	if d.FixedBytes(f.AppHash[:]) != nil {
		return f, ErrFile
	}
	meta, err := d.Bytes()
	if err != nil {
		return f, ErrFile
	}
	if f.Meta, err = DecodeMeta(meta); err != nil {
		return f, err
	}
	n, err := d.Array()
	if err != nil || n != len(f.Meta.Roots) {
		return f, ErrFile
	}
	f.Chunks = make([][]byte, n)
	for i := range f.Chunks {
		if f.Chunks[i], err = d.Bytes(); err != nil {
			return f, ErrFile
		}
	}
	if d.Done() != nil {
		return f, ErrFile
	}
	return f, nil
}

func (f *File) State() (*state.State, error) {
	r, err := NewRestorer(f.Meta, f.AppHash)
	if err != nil {
		return nil, err
	}
	for i, c := range f.Chunks {
		if err := r.Apply(i, c); err != nil {
			return nil, err
		}
	}
	return r.Finish()
}
