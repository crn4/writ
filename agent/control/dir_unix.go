//go:build unix

package control

import (
	"os"
	"syscall"
)

func checkDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm()&0o022 != 0 || st.Uid != uint32(os.Geteuid()) && st.Uid != 0 {
		return ErrDir
	}
	return nil
}
