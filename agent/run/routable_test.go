package run

import (
	"net"
	"net/netip"
	"testing"

	"github.com/crn4/writ/agent/bound"
)

func TestRoutable(t *testing.T) {
	var a Agent
	if !a.routable(netip.MustParseAddrPort("127.0.0.1:9")) {
		t.Fatal("loopback has no route")
	}
}

func TestRoutableUsesTheWireGuardBinding(t *testing.T) {
	if !bound.Needed {
		t.Skip("sockets are bound to an interface only on macOS")
	}
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Skip(err)
	}
	target := netip.MustParseAddrPort("192.0.2.1:9")
	var a Agent
	if !a.routable(target) {
		t.Skip("this host has no default route")
	}
	f := &fakeRebinder{}
	a.bound.b = f
	if !a.routable(target) {
		t.Fatal("an unbound socket lost its route")
	}
	f.ifc.Set(lo.Index, lo.Index)
	if a.routable(target) {
		t.Fatal("a target outside the bound interface's routes looks routable")
	}
	if !a.routable(netip.MustParseAddrPort("127.0.0.1:9")) {
		t.Fatal("loopback lost its route on the loopback interface")
	}
}
