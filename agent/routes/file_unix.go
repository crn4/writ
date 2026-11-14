//go:build unix

package routes

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/internal/osfile"
	"github.com/crn4/writ/params"
	"golang.org/x/sys/unix"
)

func checkDir(dir string, owner uint32) error {
	var st unix.Stat_t
	if err := unix.Lstat(dir, &st); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != owner || st.Mode&0o022 != 0 {
		return fmt.Errorf("%w: %s", ErrOwner, dir)
	}
	return nil
}

func trusted(st *unix.Stat_t, owner uint32) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Uid == owner && st.Mode&0o022 == 0
}

func Read(path string, owner uint32, network params.ULA, max int) ([]dataplane.Choice, error) {
	if err := checkDir(filepath.Dir(path), owner); errors.Is(err, unix.ENOENT) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if !trusted(&st, owner) {
		return nil, fmt.Errorf("%w: %s", ErrOwner, path)
	}
	limit := int64(max)*entrySize + entrySize
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrFile
	}
	return Parse(b, network, max)
}

func Write(path string, owner uint32, choice []dataplane.Choice) error {
	dir := filepath.Dir(path)
	if err := checkDir(dir, owner); err != nil {
		return err
	}
	return osfile.WriteAtomic(path, Encode(choice), 0o644)
}
