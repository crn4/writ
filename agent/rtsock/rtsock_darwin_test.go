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

func TestScopedMessageRoundTrip(t *testing.T) {
	for _, r := range []Route{
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Index: 5, Via: netip.MustParseAddr("192.168.0.1")},
		{Prefix: netip.MustParsePrefix("::/0"), Index: 5, Via: netip.MustParseAddr("fe80::96f7:beff:fef8:3ac"), Zone: 5},
	} {
		b, err := scopedMessage(unix.RTM_ADD, &r)
		if err != nil {
			t.Fatal(err)
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
		if err != nil || len(msgs) != 1 {
			t.Fatal(err)
		}
		got, ok := parse(msgs[0].(*route.RouteMessage))
		want := Route{Prefix: r.Prefix, Index: 5, Static: true, Gateway: true, Scoped: true, Ours: true, Via: r.Via, Zone: r.Zone}
		if !ok || got != want {
			t.Fatalf("%v: %+v", r.Prefix, got)
		}
	}
}

func TestZoneEmbeddedLikeRoute8(t *testing.T) {
	if b := embedded(netip.MustParseAddr("fe80::1"), 0x0105); b[2] != 1 || b[3] != 5 {
		t.Fatalf("link-local gateway without its zone: %x", b)
	}
	if b := embedded(netip.MustParseAddr("2001:db8::1"), 5); b != netip.MustParseAddr("2001:db8::1").As16() {
		t.Fatalf("a global address changed: %x", b)
	}
}
