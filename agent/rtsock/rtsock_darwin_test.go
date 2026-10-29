package rtsock

import (
	"net"
	"net/netip"
	"testing"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

func TestMessageRoundTrip(t *testing.T) {
	for _, s := range []string{"0.0.0.0/1", "128.0.0.0/1", "10.20.0.0/16", "::/1", "8000::/1", "fd01:203::/32"} {
		p := netip.MustParsePrefix(s)
		b, err := message(unix.RTM_ADD, p, 9)
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
		if err != nil || len(msgs) != 1 {
			t.Fatalf("%s: %v %d", s, err, len(msgs))
		}
		r, ok := parse(msgs[0].(*route.RouteMessage))
		if !ok || r != (Route{Prefix: p, Index: 9, Static: true, Ours: true}) {
			t.Fatalf("%s: parsed %+v", s, r)
		}
		if l, ok := msgs[0].(*route.RouteMessage).Addrs[unix.RTAX_GATEWAY].(*route.LinkAddr); !ok || l.Index != 9 {
			t.Fatalf("%s: the route is not through the interface", s)
		}
	}
}

func TestDumpFindsThePrimaryInterface(t *testing.T) {
	have, err := Dump()
	if err != nil {
		t.Fatal(err)
	}
	i, ok := Primary(have, false)
	if !ok {
		t.Skip("no IPv4 default route")
	}
	ifc, err := net.InterfaceByIndex(i)
	if err != nil || ifc.Flags&net.FlagUp == 0 {
		t.Fatalf("primary %d: %v", i, err)
	}
}
