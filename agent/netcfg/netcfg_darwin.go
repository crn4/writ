package netcfg

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const siocaifaddrIn6 = 0x8080691a

var seq atomic.Int32

func socket(family, typ, proto int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, err := unix.Socket(family, typ, proto)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return fd, err
}

func ioctl(fd int, req uintptr, p unsafe.Pointer) error {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, uintptr(p))
	if errno != 0 {
		return errno
	}
	return nil
}

func Up(ifname string) error {
	fd, err := socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var ifr [32]byte
	if err := name(ifr[:ifNameSize], ifname); err != nil {
		return err
	}
	if err := ioctl(fd, unix.SIOCGIFFLAGS, unsafe.Pointer(&ifr[0])); err != nil {
		return err
	}
	flags := binary.NativeEndian.Uint16(ifr[16:]) | unix.IFF_UP
	binary.NativeEndian.PutUint16(ifr[16:], flags)
	return ioctl(fd, unix.SIOCSIFFLAGS, unsafe.Pointer(&ifr[0]))
}

func Add(ifname string, p netip.Prefix) error {
	if !p.IsValid() || p.Addr().Is4In6() {
		return ErrPrefix
	}
	if p.Addr().Is4() {
		req, err := darwinIfAliasReq(ifname, p)
		if err != nil {
			return err
		}
		if err := request(unix.AF_INET, unix.SIOCAIFADDR, unsafe.Pointer(&req[0])); err != nil {
			return err
		}
	} else {
		req, err := darwinIn6AliasReq(ifname, p)
		if err != nil {
			return err
		}
		if err := request(unix.AF_INET6, siocaifaddrIn6, unsafe.Pointer(&req[0])); err != nil {
			return err
		}
	}
	return route(ifname, p)
}

func request(family int, req uintptr, p unsafe.Pointer) error {
	fd, err := socket(family, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return ioctl(fd, req, p)
}

func route(ifname string, p netip.Prefix) error {
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		return err
	}
	msg, err := darwinRouteAdd(seq.Add(1), uint16(ifc.Index), p)
	if err != nil {
		return err
	}
	fd, err := socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if _, err := unix.Write(fd, msg); err != nil && !errors.Is(err, syscall.EEXIST) {
		return err
	}
	return nil
}
