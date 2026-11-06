package clientroute

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/crn4/writ/agent/pf"
)

type hostInterface struct {
	Name      string
	Loopback  bool
	Broadcast bool
	V4        []netip.Prefix
}

var interfaces = hostInterfaces

func hostInterfaces() ([]hostInterface, error) {
	ifcs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]hostInterface, 0, len(ifcs))
	for _, ifc := range ifcs {
		h := hostInterface{Name: ifc.Name, Loopback: ifc.Flags&net.FlagLoopback != 0, Broadcast: ifc.Flags&net.FlagBroadcast != 0}
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ones, _ := ipn.Mask.Size()
				if ip, ok := netip.AddrFromSlice(ipn.IP); ok && ip.Unmap().Is4() {
					h.V4 = append(h.V4, netip.PrefixFrom(ip.Unmap(), ones))
				}
			}
		}
		out = append(out, h)
	}
	return out, nil
}

func pfName(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	for _, c := range []byte(name) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func virtualBridge(name string, virtual func(string) bool) bool {
	return strings.HasPrefix(name, "bridge") && virtual(name)
}

func broadcast(p netip.Prefix) (netip.Addr, bool) {
	if !p.Addr().Is4() || p.Bits() > 30 {
		return netip.Addr{}, false
	}
	b := p.Masked().Addr().As4()
	host := ^uint32(0) >> p.Bits()
	for i := range 4 {
		b[i] |= byte(host >> (24 - 8*i))
	}
	return netip.AddrFrom4(b), true
}

func forwarding(ifcs []hostInterface, tun string, linked bool, virtual func(string) bool) *pf.Gateway {
	g := &pf.Gateway{Forward: linked}
	for _, ifc := range ifcs {
		if ifc.Loopback || !pfName(ifc.Name) || linked && ifc.Name == tun {
			continue
		}
		for _, p := range ifc.V4 {
			if a, ok := broadcast(p); ok && ifc.Broadcast && !slices.Contains(g.Broadcasts, a) {
				g.Broadcasts = append(g.Broadcasts, a)
			}
		}
		if linked && len(ifc.V4) > 0 {
			g.Egress = append(g.Egress, ifc.Name)
		}
		if strings.HasPrefix(ifc.Name, "vmenet") || virtualBridge(ifc.Name, virtual) {
			g.Virtual = append(g.Virtual, ifc.Name)
		} else {
			g.Isolate = append(g.Isolate, ifc.Name)
		}
	}
	slices.SortFunc(g.Broadcasts, func(a, b netip.Addr) int { return a.Compare(b) })
	return g
}
