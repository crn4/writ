//go:build unix && !solaris && !aix

package proctest

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
)

func lockPort(p int) (io.Closer, bool) {
	dir := filepath.Join(os.TempDir(), "writ-ports-"+strconv.Itoa(os.Getuid()))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, false
	}
	f, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(p)), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, false
	}
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, false
	}
	return f, true
}
