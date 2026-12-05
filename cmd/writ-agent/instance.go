//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/crn4/writ/agent/config"
)

var (
	errRunning    = errors.New("another writ-agent holds the instance lock")
	errNotApplied = errors.New("the route file is written, but no running agent took it: it applies at the next start")
)

func runDirs(cfg *config.Config) error {
	for _, p := range []string{cfg.Routes.Lock, cfg.Routes.Pid, cfg.Routes.State, cfg.Gateway.State, cfg.Status.Socket} {
		if err := runDir(config.RunDir, p, 0); err != nil {
			return err
		}
	}
	return nil
}

func runDir(base, path string, owner uint32) error {
	base, d := filepath.Clean(base), filepath.Dir(path)
	if d == base || filepath.Dir(d) != base {
		return nil
	}
	if err := unix.Mkdir(d, 0o755); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	var st unix.Stat_t
	if err := unix.Lstat(d, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != owner || st.Mode&0o022 != 0 {
		return fmt.Errorf("%s %w", d, errOwner)
	}
	return nil
}

func keepOwner(f *os.File, info os.FileInfo) error {
	want, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errOwner
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if st.Uid == want.Uid && st.Gid == want.Gid {
		return nil
	}
	return f.Chown(int(want.Uid), int(want.Gid))
}

func openLock(path string, owner uint32) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != owner {
		unix.Close(fd)
		return nil, fmt.Errorf("%s %w", path, errOwner)
	}
	return os.NewFile(uintptr(fd), path), nil
}

func tryLock(path string, owner uint32) (*os.File, bool, error) {
	f, err := openLock(path, owner)
	if err != nil {
		return nil, false, err
	}
	err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if errors.Is(err, unix.EWOULDBLOCK) {
		f.Close()
		return nil, false, nil
	}
	if err != nil {
		f.Close()
		return nil, false, err
	}
	return f, true, nil
}

func lockInstance(path string, wait time.Duration) (*os.File, error) {
	deadline := time.Now().Add(wait)
	for {
		f, ok, err := tryLock(path, 0)
		if err != nil || ok {
			return f, err
		}
		if time.Now().After(deadline) {
			return nil, errRunning
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func writePid(path string) (func(), error) {
	if err := unix.Unlink(path); err != nil && !errors.Is(err, unix.ENOENT) {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o644)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	_, err = f.WriteString(strconv.Itoa(os.Getpid()) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		unix.Unlink(path)
		return nil, err
	}
	return func() { unix.Unlink(path) }, nil
}

func readPid(path string) (int, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0o022 != 0 {
		return 0, fmt.Errorf("%s %w", path, errOwner)
	}
	b := make([]byte, 16)
	n, err := f.Read(b)
	if err != nil {
		return 0, err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b[:n])))
	if err != nil || pid <= 1 {
		return 0, fmt.Errorf("%s: no pid", path)
	}
	return pid, nil
}

func signalParent(pidPath string) error {
	pid, err := readPid(pidPath)
	if err != nil {
		return errors.Join(errNotApplied, err)
	}
	if !ours(pid) {
		return errNotApplied
	}
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
		return errors.Join(errNotApplied, err)
	}
	return nil
}
