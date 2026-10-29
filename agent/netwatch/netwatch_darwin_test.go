package netwatch

import (
	"syscall"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestRouteChange(t *testing.T) {
	for typ, want := range map[byte]bool{unix.RTM_NEWADDR: true, unix.RTM_DELADDR: true, unix.RTM_IFINFO: true, unix.RTM_GET: false} {
		if got := routeChange([]byte{0, 0, 5, typ}); got != want {
			t.Fatalf("type %d: %v", typ, got)
		}
	}
	if routeChange([]byte{0, 0, 5}) {
		t.Fatal("a short message counted")
	}
}

func TestDefaultRouteChange(t *testing.T) {
	msg := func(typ, flags int, dst, mask route.Addr) []byte {
		addrs := make([]route.Addr, unix.RTAX_NETMASK+1)
		addrs[unix.RTAX_DST], addrs[unix.RTAX_GATEWAY], addrs[unix.RTAX_NETMASK] = dst, &route.Inet4Addr{IP: [4]byte{192, 168, 1, 1}}, mask
		b, err := (&route.RouteMessage{Version: syscall.RTM_VERSION, Type: typ, Flags: flags, Index: 5, Addrs: addrs}).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	zero4, half := &route.Inet4Addr{}, &route.Inet4Addr{IP: [4]byte{128}}
	for _, c := range []struct {
		name string
		b    []byte
		want bool
	}{
		{"default added", msg(unix.RTM_ADD, unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_STATIC, zero4, zero4), true},
		{"default deleted", msg(unix.RTM_DELETE, unix.RTF_UP|unix.RTF_GATEWAY, zero4, zero4), true},
		{"default v6", msg(unix.RTM_CHANGE, unix.RTF_UP|unix.RTF_GATEWAY, &route.Inet6Addr{}, &route.Inet6Addr{}), true},
		{"the agent's half default", msg(unix.RTM_ADD, unix.RTF_UP|unix.RTF_STATIC, zero4, half), false},
		{"a gateway route that is not default", msg(unix.RTM_ADD, unix.RTF_UP|unix.RTF_GATEWAY, &route.Inet4Addr{IP: [4]byte{10}}, &route.Inet4Addr{IP: [4]byte{255}}), false},
		{"a host route through a gateway", msg(unix.RTM_ADD, unix.RTF_UP|unix.RTF_GATEWAY|unix.RTF_HOST, &route.Inet4Addr{IP: [4]byte{192, 168, 1, 7}}, nil), false},
		{"a host route learned", msg(unix.RTM_ADD, unix.RTF_UP|unix.RTF_HOST, &route.Inet4Addr{IP: [4]byte{192, 168, 1, 7}}, nil), false},
		{"garbage", []byte{0, 0, 5, unix.RTM_ADD, 1, 2, 3}, false},
	} {
		if got := routeChange(c.b); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
