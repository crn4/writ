package rtsock

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

var seq atomic.Int32

func Dump() ([]Route, error) {
	b, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return nil, err
	}
	var out []Route
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok {
			continue
		}
		if r, ok := parse(rm); ok {
			out = append(out, r)
		}
	}
	return out, nil
}

func parse(m *route.RouteMessage) (Route, bool) {
	if len(m.Addrs) <= unix.RTAX_DST {
		return Route{}, false
	}
	dst, ok := addr(m.Addrs[unix.RTAX_DST])
	if !ok {
		return Route{}, false
	}
	bits := dst.BitLen()
	if m.Flags&unix.RTF_HOST == 0 {
		bits = 0
		if len(m.Addrs) > unix.RTAX_NETMASK {
			if mask, ok := addr(m.Addrs[unix.RTAX_NETMASK]); ok {
				bits = ones(mask)
			}
		}
	}
	p, err := dst.Prefix(bits)
	if err != nil {
		return Route{}, false
	}
	r := Route{Prefix: p, Index: m.Index, Static: m.Flags&unix.RTF_STATIC != 0, Gateway: m.Flags&unix.RTF_GATEWAY != 0,
		Scoped: m.Flags&unix.RTF_IFSCOPE != 0, Ours: m.Flags&unix.RTF_PROTO1 != 0}
	if len(m.Addrs) > unix.RTAX_GATEWAY {
		switch g := m.Addrs[unix.RTAX_GATEWAY].(type) {
		case *route.Inet4Addr:
			r.Via = netip.AddrFrom4(g.IP)
		case *route.Inet6Addr:
			r.Via, r.Zone = netip.AddrFrom16(g.IP), g.ZoneID
		}
	}
	return r, true
}

func addr(a route.Addr) (netip.Addr, bool) {
	switch a := a.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(a.IP), true
	case *route.Inet6Addr:
		return netip.AddrFrom16(a.IP), true
	}
	return netip.Addr{}, false
}

func ones(mask netip.Addr) int {
	n := 0
	for _, b := range mask.AsSlice() {
		for ; b&0x80 != 0; b <<= 1 {
			n++
		}
	}
	return n
}

func sockaddr(a netip.Addr) route.Addr {
	if a.Is4() {
		return &route.Inet4Addr{IP: a.As4()}
	}
	return &route.Inet6Addr{IP: a.As16()}
}

func message(typ int, p netip.Prefix, index int) ([]byte, error) {
	m := make([]byte, p.Addr().BitLen()/8)
	for i := range p.Bits() {
		m[i/8] |= 0x80 >> (i % 8)
	}
	ma, _ := netip.AddrFromSlice(m)
	addrs := make([]route.Addr, unix.RTAX_NETMASK+1)
	addrs[unix.RTAX_DST] = sockaddr(p.Masked().Addr())
	addrs[unix.RTAX_GATEWAY] = &route.LinkAddr{Index: index}
	addrs[unix.RTAX_NETMASK] = sockaddr(ma)
	rm := route.RouteMessage{Version: syscall.RTM_VERSION, Type: typ, Flags: unix.RTF_UP | unix.RTF_STATIC | unix.RTF_PROTO1, Index: index,
		ID: uintptr(unix.Getpid()), Seq: int(seq.Add(1)), Addrs: addrs}
	return rm.Marshal()
}

func send(typ int, p netip.Prefix, index int) error {
	b, err := message(typ, p, index)
	if err != nil {
		return err
	}
	return write(b)
}

func Add(p netip.Prefix, index int) error { return send(unix.RTM_ADD, p, index) }

func scopedMessage(typ int, r *Route) ([]byte, error) {
	return scopedFlags(typ, r, unix.RTF_UP|unix.RTF_STATIC|unix.RTF_PROTO1|unix.RTF_GATEWAY|unix.RTF_IFSCOPE)
}

func scopedFlags(typ int, r *Route, flags int) ([]byte, error) {
	addrs := make([]route.Addr, unix.RTAX_NETMASK+1)
	if r.Prefix.Addr().Is4() {
		addrs[unix.RTAX_DST], addrs[unix.RTAX_GATEWAY], addrs[unix.RTAX_NETMASK] = &route.Inet4Addr{}, &route.Inet4Addr{IP: r.Via.As4()}, &route.Inet4Addr{}
	} else {
		addrs[unix.RTAX_DST], addrs[unix.RTAX_GATEWAY], addrs[unix.RTAX_NETMASK] = &route.Inet6Addr{}, &route.Inet6Addr{IP: embedded(r.Via, r.Zone), ZoneID: r.Zone}, &route.Inet6Addr{}
	}
	rm := route.RouteMessage{Version: syscall.RTM_VERSION, Type: typ, Flags: flags,
		Index: r.Index, ID: uintptr(unix.Getpid()), Seq: int(seq.Add(1)), Addrs: addrs}
	return rm.Marshal()
}

func embedded(a netip.Addr, zone int) [16]byte {
	b := a.As16()
	if a.IsLinkLocalUnicast() {
		b[2], b[3] = byte(zone>>8), byte(zone)
	}
	return b
}

func write(b []byte) error {
	syscall.ForkLock.RLock()
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = unix.Write(fd, b)
	return err
}

func AddScoped(r *Route) error {
	b, err := scopedMessage(unix.RTM_ADD, r)
	if err != nil {
		return err
	}
	return write(b)
}

func HandOver(r *Route) error {
	if err := DeleteScoped(r); err != nil {
		return err
	}
	b, err := scopedFlags(unix.RTM_ADD, r, unix.RTF_UP|unix.RTF_STATIC|unix.RTF_GATEWAY|unix.RTF_IFSCOPE)
	if err != nil {
		return err
	}
	if err := write(b); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	return nil
}

func DeleteScoped(r *Route) error {
	b, err := scopedMessage(unix.RTM_DELETE, r)
	if err != nil {
		return err
	}
	return write(b)
}

func Delete(p netip.Prefix, index int) error { return send(unix.RTM_DELETE, p, index) }
