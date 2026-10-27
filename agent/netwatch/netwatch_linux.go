package netwatch

import (
	"context"
	"os"

	"golang.org/x/sys/unix"
)

func open(ctx context.Context) (<-chan struct{}, <-chan struct{}, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, nil, err
	}
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: unix.RTMGRP_LINK | unix.RTMGRP_IPV4_IFADDR | unix.RTMGRP_IPV6_IFADDR}
	if err := unix.Bind(fd, sa); err != nil {
		unix.Close(fd)
		return nil, nil, err
	}
	ch, done := watch(ctx, os.NewFile(uintptr(fd), "netlink"), func(b []byte) bool { return len(b) > 0 })
	return ch, done, nil
}
