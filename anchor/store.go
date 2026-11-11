package anchor

import (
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

	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/snapshot"
)

const snapshotExt = ".snap"

type Store struct {
	dir    string
	keep   int
	good   []int64
	served atomic.Pointer[[]int64]
}

func OpenStore(dir string, keep int) (*Store, error) {
	if keep < 1 {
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
	return &Store{dir: dir, keep: keep}, nil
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

func (s *Store) Loaded(height int64, below []int64) {
	s.good = s.good[:0]
	for _, h := range below {
		if s.version(h) == snapshot.FileVersionV2 {
			s.good = append(s.good, h)
		}
	}
	s.good = append(s.good, height)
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

func (s *Store) version(height int64) uint64 {
	f, err := os.Open(s.path(height))
	if err != nil {
		return 0
	}
	defer f.Close()
	var head [16]byte
	n, _ := io.ReadFull(f, head[:])
	v, _ := snapshot.FileVersion(head[:n])
	return v
}

func (s *Store) Save(height int64, b []byte) error {
	return writeFile(s.path(height), b)
}

func (s *Store) Prune(height int64) error {
	s.good = append(slices.DeleteFunc(s.good, func(h int64) bool { return h >= height }), height)
	if len(s.good) > s.keep {
		s.good = slices.Clone(s.good[len(s.good)-s.keep:])
	}
	served := append(slices.Clone(s.Served()), height)
	served = slices.DeleteFunc(served, func(h int64) bool { return !slices.Contains(s.good, h) })
	slices.Sort(served)
	served = slices.Compact(served)
	s.served.Store(&served)
	heights, err := s.Heights()
	if err != nil {
		return err
	}
	var errs []error
	for _, h := range heights {
		if !slices.Contains(s.good, h) {
			if err := os.Remove(s.path(h)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	errs = append(errs, osfile.SyncDir(s.dir))
	return errors.Join(errs...)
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
