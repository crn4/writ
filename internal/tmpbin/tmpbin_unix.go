//go:build unix && !solaris && !aix

package tmpbin

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	heldMu sync.Mutex
	held   []*os.File
)

func Dir() (string, error) {
	tmp := os.TempDir()
	sweep(tmp, time.Now())
	dir, err := os.MkdirTemp(tmp, prefix)
	if err != nil {
		return "", err
	}
	f, err := lock(dir)
	if err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	heldMu.Lock()
	held = append(held, f)
	heldMu.Unlock()
	return dir, nil
}

func lock(dir string) (*os.File, error) {
	next := filepath.Join(dir, lockName+".new")
	f, err := os.OpenFile(next, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	if err := os.Rename(next, filepath.Join(dir, lockName)); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func sweep(tmp string, now time.Time) {
	entries, err := os.ReadDir(tmp)
	if err != nil {
		return
	}
	uid := uint32(os.Getuid())
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || !ours(name) {
			continue
		}
		fi, err := e.Info()
		if err != nil || fi.Mode()&fs.ModeSymlink != 0 {
			continue
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uid {
			continue
		}
		dir := filepath.Join(tmp, name)
		if abandoned(dir, now.Sub(fi.ModTime())) {
			os.RemoveAll(dir)
		}
	}
}

func ours(name string) bool {
	tail, ok := strings.CutPrefix(name, prefix)
	if !ok || tail == "" {
		return false
	}
	for _, c := range tail {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func abandoned(dir string, age time.Duration) bool {
	f, err := os.OpenFile(filepath.Join(dir, lockName), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return age > unlocked
	}
	if err != nil {
		return false
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return false
	}
	return true
}
