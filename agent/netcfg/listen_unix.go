//go:build linux || darwin

package netcfg

import (
	"net/netip"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func Listen(a netip.Addr, port uint16) (udp, tcp *os.File, err error) {
	if !a.IsValid() || a.Is4In6() {
		return nil, nil, ErrPrefix
	}
	u, err := bound(a, port, unix.SOCK_DGRAM)
	if err != nil {
		return nil, nil, err
	}
	t, err := bound(a, port, unix.SOCK_STREAM)
	if err == nil {
		err = unix.Listen(t, unix.SOMAXCONN)
		if err != nil {
			unix.Close(t)
		}
	}
	if err != nil {
		unix.Close(u)
		return nil, nil, err
	}
	return os.NewFile(uintptr(u), "dns-udp"), os.NewFile(uintptr(t), "dns-tcp"), nil
}

func bound(a netip.Addr, port uint16, typ int) (int, error) {
	family := unix.AF_INET6
	var sa unix.Sockaddr = &unix.SockaddrInet6{Port: int(port), Addr: a.As16()}
	if a.Is4() {
		family = unix.AF_INET
		sa = &unix.SockaddrInet4{Port: int(port), Addr: a.As4()}
	}
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(family, typ, 0)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return -1, err
	}
	if err = options(fd, family, typ); err == nil {
		err = unix.Bind(fd, sa)
	}
	if err != nil {
		unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func options(fd, family, typ int) error {
	if typ == unix.SOCK_STREAM || reuseUDP {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			return err
		}
	}
	if family == unix.AF_INET6 {
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 1); err != nil {
			return err
		}
	}
	return freebind(fd, family)
}
