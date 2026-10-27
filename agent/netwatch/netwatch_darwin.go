package netwatch

import (
	"context"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func open(ctx context.Context) (<-chan struct{}, <-chan struct{}, error) {
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	ch, done := watch(ctx, os.NewFile(uintptr(fd), "route"), routeChange)
	return ch, done, nil
}

func routeChange(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	switch b[3] {
	case unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO:
		return true
	}
	return false
}
