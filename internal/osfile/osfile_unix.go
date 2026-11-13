//go:build !windows

package osfile

import (
	"os"
	"syscall"
)

const dirSync = true

func CreatePrivate(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
}

func OpenNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
}

func CheckPrivate(_ string, info os.FileInfo) error {
	if info.Mode().Perm()&0o077 != 0 {
		return ErrShared
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Geteuid()) {
		return ErrOwner
	}
	return nil
}
