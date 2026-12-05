package gateway

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

type VPNRoute struct {
	Prefix netip.Prefix
	Ifc    string
}

type Resolver struct {
	Domain  string
	Servers []netip.Addr
	Port    int
	Ifc     string
}

type Proposal struct {
	Routes  []VPNRoute
	DNS     []netip.Addr
	Dropped []netip.Addr
}

func (p *Proposal) Fact() (op.Prefixes, op.Addresses, error) {
	ps := make([]op.Prefix, len(p.Routes))
	for i, r := range p.Routes {
		a := r.Prefix.Addr().As4()
		ps[i] = op.Prefix{Size: 4, Bits: uint8(r.Prefix.Bits())}
		copy(ps[i].Addr[:], a[:])
	}
	prefixes, err := op.NewPrefixes(ps...)
	if err != nil {
		return op.Prefixes{}, op.Addresses{}, err
	}
	as := make([]op.Address, len(p.DNS))
	for i, a := range p.DNS {
		as[i] = op.AddressOf(a)
	}
	dns, err := op.NewAddresses(as...)
	return prefixes, dns, err
}

func Propose(routes []VPNRoute, own string, resolvers []Resolver, network params.ULA) Proposal {
	var p Proposal
	for _, r := range routes {
		if !vpnName(r.Ifc) || r.Ifc == own || r.Prefix.Bits() == 0 {
			continue
		}
		pf := op.Prefix{Size: 4, Bits: uint8(r.Prefix.Bits())}
		a := r.Prefix.Addr().As4()
		copy(pf.Addr[:], a[:])
		if authz.ReservedRoute(must1(op.NewPrefixes(pf)), network) || holdsReserved(r.Prefix) {
			continue
		}
		p.Routes = append(p.Routes, r)
	}
	p.Routes = slices.DeleteFunc(p.Routes, func(r VPNRoute) bool {
		return slices.ContainsFunc(p.Routes, func(o VPNRoute) bool {
			return o.Prefix != r.Prefix && o.Prefix.Bits() <= r.Prefix.Bits() && o.Prefix.Contains(r.Prefix.Addr()) ||
				o.Prefix == r.Prefix && o.Ifc < r.Ifc
		})
	})
	slices.SortFunc(p.Routes, func(a, b VPNRoute) int { return a.Prefix.Addr().Compare(b.Prefix.Addr()) })
	p.Routes = slices.CompactFunc(p.Routes, func(a, b VPNRoute) bool { return a.Prefix == b.Prefix })
	prefixes, _, err := p.Fact()
	if err != nil {
		p.Routes = nil
		return p
	}
	for _, r := range resolvers {
		if r.Port != 53 || r.Domain != "" && (r.Ifc == "" || r.Ifc == own || !vpnName(r.Ifc)) {
			continue
		}
		for _, a := range r.Servers {
			if slices.Contains(p.DNS, a) || slices.Contains(p.Dropped, a) {
				continue
			}
			one := must1(op.NewAddresses(op.AddressOf(a)))
			if !a.Is4() || len(p.DNS) == op.MaxDNS || !authz.RouteDNS(prefixes, one, network) || !throughOffered(routes, p.Routes, a) {
				p.Dropped = append(p.Dropped, a)
				continue
			}
			p.DNS = append(p.DNS, a)
		}
	}
	p.Dropped = slices.DeleteFunc(p.Dropped, func(a netip.Addr) bool { return a.IsLoopback() })
	return p
}

func throughOffered(routes, offered []VPNRoute, a netip.Addr) bool {
	ifc, ok := via(routes, a)
	route, found := routeOf(offered, a)
	return ok && found && ifc == route
}

func via(routes []VPNRoute, a netip.Addr) (string, bool) {
	best, ifc, ok := -1, "", false
	for _, r := range routes {
		if !r.Prefix.Contains(a) {
			continue
		}
		switch {
		case r.Prefix.Bits() > best:
			best, ifc, ok = r.Prefix.Bits(), r.Ifc, true
		case r.Prefix.Bits() == best && r.Ifc != ifc:
			ok = false
		}
	}
	return ifc, ok
}

func routeOf(rs []VPNRoute, a netip.Addr) (string, bool) {
	for _, r := range rs {
		if r.Prefix.Contains(a) {
			return r.Ifc, true
		}
	}
	return "", false
}

func holdsReserved(p netip.Prefix) bool {
	reserved, unroutable := op.Reserved(), op.Unroutable()
	for _, r := range append(reserved[:], unroutable[:]...) {
		if r.Size != 4 {
			continue
		}
		q := netip.PrefixFrom(netip.AddrFrom4([4]byte(r.Addr[:4])), int(r.Bits))
		if p.Overlaps(q) {
			return true
		}
	}
	return false
}

func must1[T any](v T, _ error) T { return v }

func vpnName(ifc string) bool {
	n, ok := strings.CutPrefix(ifc, "utun")
	if !ok || n == "" {
		return false
	}
	_, err := strconv.ParseUint(n, 10, 16)
	return err == nil
}

func ParseNetstat(b []byte) []VPNRoute {
	var out []VPNRoute
	header := false
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[0] == "Destination" {
			header = true
			continue
		}
		if !header || len(f) < 4 {
			continue
		}
		flags, ifc := f[2], f[3]
		if strings.ContainsAny(flags, "WLm") {
			continue
		}
		p, ok := netstatPrefix(f[0], strings.Contains(flags, "H"))
		if !ok {
			continue
		}
		out = append(out, VPNRoute{Prefix: p, Ifc: ifc})
	}
	return out
}

func netstatPrefix(dst string, host bool) (netip.Prefix, bool) {
	if dst == "default" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	addr, bitsText, slash := strings.Cut(dst, "/")
	parts := strings.Split(addr, ".")
	if len(parts) > 4 {
		return netip.Prefix{}, false
	}
	var a [4]byte
	for i, part := range parts {
		v, err := strconv.ParseUint(part, 10, 8)
		if err != nil {
			return netip.Prefix{}, false
		}
		a[i] = byte(v)
	}
	bits := 8 * len(parts)
	if host {
		bits = 32
	}
	if slash {
		v, err := strconv.ParseUint(bitsText, 10, 8)
		if err != nil || v > 32 {
			return netip.Prefix{}, false
		}
		bits = int(v)
	}
	p := netip.PrefixFrom(netip.AddrFrom4(a), bits)
	return p, p.Masked() == p
}

func ParseIfconfig(b []byte) map[string][]netip.Addr {
	out := map[string][]netip.Addr{}
	cur := ""
	for _, line := range strings.Split(string(b), "\n") {
		if line == "" {
			continue
		}
		if line[0] != ' ' && line[0] != '\t' {
			name, _, ok := strings.Cut(line, ":")
			cur = ""
			if ok && !strings.ContainsAny(name, " \t") {
				cur = name
			}
			continue
		}
		f := strings.Fields(line)
		if cur == "" || len(f) < 2 || f[0] != "inet" && f[0] != "inet6" {
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil {
			out[cur] = append(out[cur], a)
		}
	}
	return out
}

func TunnelOf(ifcs map[string][]netip.Addr, addr netip.Addr) string {
	for name, as := range ifcs {
		if slices.Contains(as, addr) {
			return name
		}
	}
	return ""
}

func ParseScutil(b []byte) []Resolver {
	var out []Resolver
	var cur *Resolver
	for _, line := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "resolver #") {
			out = append(out, Resolver{Port: 53})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil || t == "" {
			cur = nil
			continue
		}
		key, value, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch {
		case key == "domain":
			cur.Domain = value
		case strings.HasPrefix(key, "nameserver["):
			if a, err := netip.ParseAddr(value); err == nil {
				cur.Servers = append(cur.Servers, a.Unmap())
			}
		case key == "port":
			cur.Port, _ = strconv.Atoi(value)
		case key == "if_index":
			if open, close := strings.IndexByte(value, '('), strings.IndexByte(value, ')'); open >= 0 && close > open {
				cur.Ifc = value[open+1 : close]
			}
		}
	}
	return out
}
