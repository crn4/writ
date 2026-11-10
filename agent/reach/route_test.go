package reach

import (
	"net"
	"net/netip"
	"os"
	"syscall"
	"testing"
)

func TestNoRoute(t *testing.T) {
	if !Routable(&net.Dialer{}, netip.MustParseAddrPort("127.0.0.1:9")) {
		t.Fatal("loopback has no route")
	}
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{syscall.ENETUNREACH, true},
		{syscall.EHOSTUNREACH, true},
		{syscall.EAFNOSUPPORT, true},
		{syscall.EADDRNOTAVAIL, true},
		{syscall.EINVAL, true},
		{syscall.EACCES, false},
		{syscall.EMFILE, false},
		{syscall.ENOBUFS, false},
	} {
		var err error
		if tc.err != nil {
			err = &net.OpError{Op: "dial", Net: "udp", Err: os.NewSyscallError("connect", tc.err)}
		}
		if got := NoRoute(err); got != tc.want {
			t.Fatalf("%v: no route %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestPublicPolicy(t *testing.T) {
	p := Policy{Public: true, Network: network}
	for _, tc := range []struct {
		addr string
		want bool
	}{
		{"203.0.113.1:51820", true},
		{"[2001:db8::1]:51820", true},
		{"192.168.1.10:51820", false},
		{"10.0.0.1:51820", false},
		{"172.16.0.1:51820", false},
		{"[fd12::1]:51820", false},
		{"100.64.0.9:51820", false},
	} {
		if got := p.Usable(netip.MustParseAddrPort(tc.addr)); got != tc.want {
			t.Fatalf("%s: usable %v, want %v", tc.addr, got, tc.want)
		}
	}
	if !(&Policy{Network: network}).Usable(netip.MustParseAddrPort("192.168.1.10:51820")) {
		t.Fatal("a private address refused without Public")
	}
}
