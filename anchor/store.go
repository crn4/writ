package anchor

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

const (
	snapshotVersion = 1
	snapshotExt     = ".snap"
)

var ErrSnapshotFile = errors.New("anchor: snapshot file is damaged")

type Mark struct {
	Height int64
	Time   uint64
}

type Saved struct {
	Height  int64
	Time    uint64
	AppHash [sha256.Size]byte
	Marks   []Mark
	Meta    snapshot.Meta
	Chunks  [][]byte
}

type Store struct {
	dir      string
	keep     int
	chunkMax int
	taker    snapshot.Taker
	kept     atomic.Pointer[[]*Saved]
	skipped  []int64
}

func OpenStore(dir string, keep, chunkMax int) (*Store, error) {
	if keep < 1 || chunkMax < 1 {
		return nil, ErrConfig
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	tmp, err := filepath.Glob(filepath.Join(dir, "*"+snapshotExt+".*.tmp"))
	if err != nil {
		return nil, err
	}
	for _, p := range tmp {
		if err := os.Remove(p); err != nil {
			return nil, err
		}
	}
	s := &Store{dir: dir, keep: keep, chunkMax: chunkMax}
	heights, err := s.Heights()
	if err != nil {
		return nil, err
	}
	var kept []*Saved
	for _, h := range heights {
		sv, err := s.Load(h)
		if err == nil {
			if _, err = sv.State(); err == nil {
				kept = append(kept, sv)
				continue
			}
		}
		s.skipped = append(s.skipped, h)
	}
	s.kept.Store(&kept)
	return s, nil
}

func (s *Store) Kept() []*Saved { return *s.kept.Load() }

func (s *Store) Get(height int64) *Saved {
	for _, sv := range s.Kept() {
		if sv.Height == height {
			return sv
		}
	}
	return nil
}

func (s *Store) path(height int64) string {
	return filepath.Join(s.dir, fmt.Sprintf("%020d%s", height, snapshotExt))
}

func (s *Store) Heights() ([]int64, error) {
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	var out []int64
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), snapshotExt)
		if !ok || len(name) != 20 || !e.Type().IsRegular() {
			continue
		}
		h, err := strconv.ParseInt(name, 10, 64)
		if err != nil || h < 1 {
			continue
		}
		out = append(out, h)
	}
	slices.Sort(out)
	return out, nil
}

func (s *Store) Save(height int64, t uint64, marks []Mark, st *state.State, chunkLog uint8) error {
	m, chunks := s.chunks(st, chunkLog)
	h := st.AppHash()
	b := codec.AppendArray(nil, 7)
	b = codec.AppendUint(b, snapshotVersion)
	b = codec.AppendUint(b, uint64(height))
	b = codec.AppendUint(b, t)
	b = codec.AppendBytes(b, h[:])
	b = codec.AppendArray(b, uint64(len(marks)))
	for _, k := range marks {
		b = codec.AppendUint(codec.AppendUint(codec.AppendArray(b, 2), uint64(k.Height)), k.Time)
	}
	b = codec.AppendBytes(b, m.Append(nil))
	b = codec.AppendArray(b, uint64(len(chunks)))
	for _, c := range chunks {
		b = codec.AppendBytes(b, c)
	}
	if err := writeFile(s.path(height), b); err != nil {
		return err
	}
	sv, err := s.Load(height)
	if err != nil {
		return err
	}
	if _, err := sv.State(); err != nil {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(s.Kept()), func(o *Saved) bool { return o.Height == height })
	kept = append(kept, sv)
	slices.SortFunc(kept, func(x, y *Saved) int { return cmp.Compare(x.Height, y.Height) })
	if err := s.prune(); err != nil {
		return err
	}
	heights, err := s.Heights()
	if err != nil {
		return err
	}
	kept = slices.DeleteFunc(kept, func(o *Saved) bool { return !slices.Contains(heights, o.Height) })
	s.kept.Store(&kept)
	return nil
}

func (s *Store) chunks(st *state.State, chunkLog uint8) (snapshot.Meta, [][]byte) {
	for {
		m := s.taker.Meta(st, chunkLog)
		chunks := make([][]byte, len(m.Roots))
		fits := true
		for i := range m.Roots {
			chunks[i] = snapshot.AppendChunk(nil, st, &m, i)
			fits = fits && len(chunks[i]) <= s.chunkMax
		}
		if fits || chunkLog == 0 {
			return m, chunks
		}
		chunkLog--
	}
}

func (s *Store) prune() error {
	heights, err := s.Heights()
	if err != nil {
		return err
	}
	for len(heights) > s.keep {
		if err := os.Remove(s.path(heights[0])); err != nil {
			return err
		}
		heights = heights[1:]
	}
	return osfile.SyncDir(s.dir)
}

func (s *Store) Load(height int64) (*Saved, error) {
	b, err := os.ReadFile(s.path(height))
	if err != nil {
		return nil, err
	}
	sv, err := decodeSaved(b)
	if err != nil || sv.Height != height {
		return nil, ErrSnapshotFile
	}
	return sv, nil
}

func decodeSaved(b []byte) (*Saved, error) {
	d := codec.NewDecoder(b)
	if err := d.ArrayOf(7); err != nil {
		return nil, err
	}
	v, err := d.Uint()
	if err != nil || v != snapshotVersion {
		return nil, ErrSnapshotFile
	}
	sv := &Saved{}
	h, err := d.Uint()
	if err != nil || h < 1 || h > 1<<62 {
		return nil, ErrSnapshotFile
	}
	sv.Height = int64(h)
	if sv.Time, err = d.Uint(); err != nil {
		return nil, err
	}
	if err := d.FixedBytes(sv.AppHash[:]); err != nil {
		return nil, err
	}
	n, err := d.Array()
	if err != nil {
		return nil, err
	}
	sv.Marks = make([]Mark, n)
	for i := range sv.Marks {
		if err := d.ArrayOf(2); err != nil {
			return nil, err
		}
		mh, err := d.Uint()
		if err != nil || mh < 1 || mh > uint64(sv.Height) || (i > 0 && int64(mh) <= sv.Marks[i-1].Height) {
			return nil, ErrSnapshotFile
		}
		if sv.Marks[i].Time, err = d.Uint(); err != nil {
			return nil, err
		}
		sv.Marks[i].Height = int64(mh)
	}
	meta, err := d.Bytes()
	if err != nil {
		return nil, err
	}
	if sv.Meta, err = snapshot.DecodeMeta(meta); err != nil {
		return nil, err
	}
	n, err = d.Array()
	if err != nil || n != len(sv.Meta.Roots) {
		return nil, ErrSnapshotFile
	}
	sv.Chunks = make([][]byte, n)
	for i := range sv.Chunks {
		if sv.Chunks[i], err = d.Bytes(); err != nil {
			return nil, err
		}
	}
	return sv, d.Done()
}

func (sv *Saved) State() (*state.State, error) {
	r, err := snapshot.NewRestorer(sv.Meta, sv.AppHash)
	if err != nil {
		return nil, err
	}
	for i, c := range sv.Chunks {
		if err := r.Apply(i, c); err != nil {
			return nil, err
		}
	}
	return r.Finish()
}

func (s *Store) Latest() (*Saved, *state.State, []int64, error) {
	kept := s.Kept()
	for i := len(kept) - 1; i >= 0; i-- {
		st, err := kept[i].State()
		if err == nil {
			return kept[i], st, s.skipped, nil
		}
	}
	return nil, nil, s.skipped, nil
}

func writeFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return osfile.SyncDir(filepath.Dir(path))
}
