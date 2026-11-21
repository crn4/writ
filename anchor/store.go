package anchor

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/snapshot"
)

const snapshotExt = ".snap"

type held struct {
	height int64
	time   uint64
	size   int64
	cum    int64
}

type blockSizes interface {
	Base() int64
	LoadBlockMeta(height int64) *types.BlockMeta
}

type Store struct {
	dir     string
	keep    int
	p       *snapshot.Params
	good    []held
	served  atomic.Pointer[[]int64]
	saved   held
	cum     int64
	counted int64
}

func OpenStore(dir string, keep int, p *snapshot.Params) (*Store, error) {
	if keep < 1 || p == nil {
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
	return &Store{dir: dir, keep: keep, p: p}, nil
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

func (s *Store) Read(height int64) ([]byte, error) {
	return os.ReadFile(s.path(height))
}

func (s *Store) Loaded(height int64, t uint64, below []int64) {
	s.good = s.good[:0]
	for _, h := range below {
		if m, err := s.head(h); err == nil && m.Height == uint64(h) && m.Regenesis == 0 {
			s.good = append(s.good, held{h, m.Time, s.fileSize(h), -1})
		}
	}
	s.good = append(s.good, held{height, t, s.fileSize(height), -1})
	s.served.Store(&[]int64{height})
}

func (s *Store) Served() []int64 {
	if p := s.served.Load(); p != nil {
		return *p
	}
	return nil
}

func (s *Store) Open(height int64) (*os.File, error) {
	return os.Open(s.path(height))
}

func (s *Store) head(height int64) (snapshot.Manifest, error) {
	f, err := os.Open(s.path(height))
	if err != nil {
		return snapshot.Manifest{}, err
	}
	defer f.Close()
	b := make([]byte, s.p.MaxManifestBytes+64)
	n, _ := io.ReadFull(f, b)
	return snapshot.DecodeHead(b[:n], s.p)
}

func (s *Store) fileSize(height int64) int64 {
	st, err := os.Stat(s.path(height))
	if err != nil {
		return 0
	}
	return st.Size()
}

func (s *Store) Save(height int64, b []byte) error {
	s.saved = held{height: height, size: int64(len(b))}
	return writeFile(s.path(height), b)
}

func (s *Store) Count(blocks blockSizes, to int64) {
	if s.counted == 0 {
		base := blocks.Base()
		if base == 0 {
			return
		}
		s.counted = base - 1
	}
	for h := s.counted + 1; h <= to; h++ {
		if m := blocks.LoadBlockMeta(h); m != nil {
			s.cum += int64(m.BlockSize)
		}
		for i := range s.good {
			if s.good[i].height == h {
				s.good[i].cum = s.cum
			}
		}
	}
	s.counted = max(s.counted, to)
}

func (s *Store) cumAt(height int64) int64 {
	if s.counted == height && height > 0 {
		return s.cum
	}
	return -1
}

func (s *Store) Prune(height int64, t uint64, window uint64, base int64, budget int64) (int64, int64, error) {
	size := int64(0)
	if s.saved.height == height {
		size = s.saved.size
	}
	s.good = append(slices.DeleteFunc(s.good, func(h held) bool { return h.height >= height }), held{height, t, size, s.cumAt(height)})
	kept, old, bytes := retention(s.good, s.keep, window, budget, s.cum)
	if base > 0 && !slices.ContainsFunc(kept, func(h held) bool { return h.height == base }) {
		if i := slices.IndexFunc(s.good, func(h held) bool { return h.height == base }); i >= 0 {
			kept = append(kept, s.good[i])
			slices.SortFunc(kept, func(a, b held) int { return cmp.Compare(a.height, b.height) })
		}
	}
	s.good = kept
	heldHeight := func(h int64) bool { return slices.ContainsFunc(s.good, func(x held) bool { return x.height == h }) }
	served := append(slices.Clone(s.Served()), height)
	served = slices.DeleteFunc(served, func(h int64) bool { return !heldHeight(h) })
	slices.Sort(served)
	served = slices.Compact(served)
	s.served.Store(&served)
	heights, err := s.Heights()
	if err != nil {
		return old, bytes, err
	}
	var errs []error
	for _, h := range heights {
		if !heldHeight(h) {
			if err := os.Remove(s.path(h)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	errs = append(errs, osfile.SyncDir(s.dir))
	return old, bytes, errors.Join(errs...)
}

func (s *Store) Newest() int64 {
	if len(s.good) == 0 {
		return 0
	}
	return s.good[len(s.good)-1].height
}

func (s *Store) Oldest() int64 {
	if len(s.good) == 0 {
		return 0
	}
	return s.good[0].height
}

func retention(files []held, keep int, window uint64, budget int64, cumHead int64) ([]held, int64, int64) {
	n := len(files)
	if n == 0 {
		return nil, 0, 0
	}
	fresh := max(0, n-keep)
	if window == 0 {
		return slices.Clone(files[fresh:]), 0, 0
	}
	newest := files[n-1].time
	old := -1
	for i, f := range files {
		if newest >= window && f.time <= newest-window {
			old = i
		}
	}
	if budget > 0 && newest >= retainFloor {
		last := -1
		for i, f := range files {
			if f.time <= newest-retainFloor {
				last = i
			}
		}
		pick := last
		for i := 0; i < last; i++ {
			if b, ok := heldBytes(files, fresh, i, cumHead); ok && b <= budget {
				pick = i
				break
			}
		}
		old = max(old, pick)
	}
	var kept []held
	for i, f := range files {
		if i >= fresh || i == old || i == old+1 {
			kept = append(kept, f)
		}
	}
	b, _ := heldBytes(files, fresh, old, cumHead)
	if old < 0 {
		return kept, 0, b
	}
	return kept, files[old].height, b
}

func heldBytes(files []held, fresh, old int, cumHead int64) (int64, bool) {
	blocks, ok := cumHead, true
	if old >= 0 {
		blocks, ok = cumHead-files[old].cum, files[old].cum >= 0
	}
	for i, f := range files {
		if i >= fresh || i == old || i == old+1 {
			blocks += f.size
		}
	}
	return blocks, ok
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
