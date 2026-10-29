package resolver

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"github.com/crn4/writ/codec"
	"golang.org/x/sys/unix"
)

var (
	ErrDir   = errors.New("resolver: the directory must belong to the agent's owner and be writable by no one else")
	ErrLabel = errors.New("resolver: not a label")
)

type Files struct {
	dir  string
	name string
	port uint16
}

func NewFiles(dir string, label []byte, port uint16) (*Files, error) {
	if !codec.ValidLabel(label) {
		return nil, ErrLabel
	}
	return &Files{dir: dir, name: string(label) + ".internal", port: port}, nil
}

func (f *Files) Path() string { return filepath.Join(f.dir, f.name) }

func (f *Files) Integrate(served []netip.Addr) error {
	if len(served) == 0 {
		return os.ErrInvalid
	}
	if err := os.Mkdir(f.dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := private(f.dir); err != nil {
		return err
	}
	var b []byte
	for _, a := range served {
		b = fmt.Appendf(b, "nameserver %s\n", a)
	}
	if f.port != 53 {
		b = fmt.Appendf(b, "port %d\n", f.port)
	}
	tmp := f.Path() + ".tmp"
	fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), tmp)
	_, err = file.Write(b)
	if err == nil {
		err = file.Chmod(0o644)
	}
	if err == nil {
		err = file.Sync()
	}
	if cerr := file.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, f.Path())
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

func (f *Files) Refresh() error { return nil }

func (f *Files) Close() error {
	if err := os.Remove(f.Path()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func private(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || st.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0o022 != 0 {
		return ErrDir
	}
	return nil
}

func (f *Files) SetExit(bool) error { return nil }
