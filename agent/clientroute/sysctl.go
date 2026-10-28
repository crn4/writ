package clientroute

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const rpFilter = "net/ipv4/conf/all/rp_filter"

func (c *Config) path() string { return filepath.Join(c.Root, rpFilter) }

func read(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func put(path, v string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(v)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func saved(state string) (string, bool, error) {
	fd, err := unix.Open(state, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	f := os.NewFile(uintptr(fd), state)
	defer f.Close()
	b := make([]byte, 8)
	n, err := f.Read(b)
	if err != nil {
		return "", false, err
	}
	v := strings.TrimSpace(string(b[:n]))
	if v != "0" && v != "1" && v != "2" {
		return "", false, os.ErrInvalid
	}
	return v, true, nil
}

func save(state, v string) error {
	tmp := state + ".tmp"
	if err := unix.Unlink(tmp); err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, err = f.WriteString(v)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, state)
	}
	return err
}

func loosen(c *Config) error {
	cur, err := read(c.path())
	if err != nil || cur == "2" {
		return err
	}
	if err := save(c.State, cur); err != nil {
		return err
	}
	return put(c.path(), "2")
}

func restore(c *Config) error {
	before, ok, err := saved(c.State)
	if err != nil || !ok {
		return err
	}
	if cur, err := read(c.path()); err == nil && cur == "2" {
		if err := put(c.path(), before); err != nil {
			return err
		}
	}
	return os.Remove(c.State)
}
