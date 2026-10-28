//go:build linux || darwin

package netcfg

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/unix"
)

func TestListen(t *testing.T) {
	for _, a := range []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")} {
		u, tc, err := Listen(a, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []int{int(u.Fd()), int(tc.Fd())} {
			if fl, err := unix.FcntlInt(uintptr(f), unix.F_GETFD, 0); err != nil || fl&unix.FD_CLOEXEC == 0 {
				t.Fatalf("%v: a descriptor without close-on-exec", a)
			}
			if v, err := unix.GetsockoptInt(f, unix.SOL_SOCKET, unix.SO_REUSEADDR); err != nil || (v != 0) != (f == int(tc.Fd()) || reuseUDP) {
				t.Fatalf("%v: SO_REUSEADDR %d %v (a specific address next to a wildcard listener needs it on macOS)", a, v, err)
			}
			if a.Is6() {
				if v, err := unix.GetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY); err != nil || v != 1 {
					t.Fatalf("%v: not IPv6 only", a)
				}
			}
		}
		pc, err := net.FilePacketConn(u)
		if err != nil {
			t.Fatal(err)
		}
		l, err := net.FileListener(tc)
		if err != nil {
			t.Fatal(err)
		}
		u.Close()
		tc.Close()
		if got := netip.MustParseAddrPort(pc.LocalAddr().String()).Addr(); got != a {
			t.Fatalf("UDP bound to %v", got)
		}
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatalf("%v: TCP is not listening: %v", a, err)
		}
		c.Close()
		pc.Close()
		l.Close()
	}
	if _, _, err := Listen(netip.MustParseAddr("::ffff:127.0.0.1"), 0); err == nil {
		t.Fatal("a mapped address was bound")
	}
	if _, _, err := Listen(netip.MustParseAddr("192.0.2.77"), 0); err == nil && !freebinds {
		t.Fatal("bound an address that is not on the host")
	}
}

func TestListenNotShared(t *testing.T) {
	u, tc, err := Listen(netip.MustParseAddr("127.0.0.1"), 0)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	defer tc.Close()
	sa, err := unix.Getsockname(int(u.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
	if err := unix.Bind(fd, sa); err == nil {
		t.Fatal("another socket bound the same address and port")
	}
}
