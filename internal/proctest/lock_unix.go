//go:build unix && !solaris && !aix

package proctest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
)

var swept sync.Once

func portDir() string {
	return filepath.Join(os.TempDir(), "writ-ports-"+strconv.Itoa(os.Getuid()))
}

var errPortDir = errors.New("proctest: the port lock directory is not a directory only this user owns and opens")

func portDirReady() error {
	dir := portDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return ownDir(dir, os.Getuid())
}

func lockPort(p int) (io.Closer, bool) {
	if portDirReady() != nil {
		return nil, false
	}
	dir := portDir()
	swept.Do(func() { sweep(dir) })
	return lockIn(dir, strconv.Itoa(p))
}

func ownDir(dir string, uid int) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !info.IsDir() || info.Mode().Perm() != 0o700 || !ok || int(st.Uid) != uid {
		return fmt.Errorf("%w: %s", errPortDir, dir)
	}
	return nil
}

type portLock struct {
	f    *os.File
	path string
}

func (l *portLock) Close() error {
	if l.f == nil {
		return os.ErrClosed
	}
	os.Remove(l.path)
	err := l.f.Close()
	l.f = nil
	return err
}

func lockIn(dir, name string) (*portLock, bool) {
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, false
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, false
	}
	held, err1 := f.Stat()
	named, err2 := os.Lstat(path)
	if err1 != nil || err2 != nil || !os.SameFile(held, named) {
		f.Close()
		return nil, false
	}
	return &portLock{f: f, path: path}, true
}

func sweep(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil || !e.Type().IsRegular() {
			continue
		}
		if l, ok := lockIn(dir, e.Name()); ok {
			l.Close()
		}
	}
}
