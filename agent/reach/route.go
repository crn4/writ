package reach

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
)

func Routable(d *net.Dialer, to netip.AddrPort) bool {
	c, err := d.Dial("udp", to.String())
	if err == nil {
		c.Close()
	}
	return !NoRoute(err)
}

func NoRoute(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.EINVAL)
}
