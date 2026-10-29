package netwatch

import (
	"context"
	"os"
	"syscall"

	"golang.org/x/net/route"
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
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
		return defaultRoute(b)
	}
	return false
}

func defaultRoute(b []byte) bool {
	msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil || len(msgs) != 1 {
		return false
	}
	m, ok := msgs[0].(*route.RouteMessage)
	if !ok || m.Flags&unix.RTF_GATEWAY == 0 || len(m.Addrs) <= unix.RTAX_DST {
		return false
	}
	if !unspecified(m.Addrs[unix.RTAX_DST]) {
		return false
	}
	return len(m.Addrs) <= unix.RTAX_NETMASK || m.Addrs[unix.RTAX_NETMASK] == nil || unspecified(m.Addrs[unix.RTAX_NETMASK])
}

func unspecified(a route.Addr) bool {
	switch a := a.(type) {
	case *route.Inet4Addr:
		return a.IP == [4]byte{}
	case *route.Inet6Addr:
		return a.IP == [16]byte{}
	}
	return false
}
