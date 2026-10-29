package pf

import (
	"fmt"
	"net/netip"
	"strings"
)

const Anchor = "com.apple/000.writ"

var (
	carrierGrade = netip.MustParsePrefix("100.64.0.0/10")
	loopback4    = netip.MustParsePrefix("127.0.0.0/8")
	linkLocal6   = netip.MustParsePrefix("fe80::/10")
)

type Bridge struct {
	Name    string
	Subnets []netip.Prefix
}

type Rules struct {
	Tun       string
	Child     uint32
	Network   netip.Prefix
	V4, V6    netip.Addr
	Chosen    []netip.Prefix
	Exit      bool
	Resolvers []netip.Addr
	DNSPort   uint16
	Bridges   []Bridge
}

func list[T fmt.Stringer](xs []T) string {
	s := make([]string, len(xs))
	for i, x := range xs {
		s[i] = x.String()
	}
	if len(s) == 1 {
		return s[0]
	}
	return "{ " + strings.Join(s, " ") + " }"
}

func (r *Rules) own() []netip.Addr {
	var out []netip.Addr
	for _, a := range []netip.Addr{r.V6, r.V4} {
		if a.IsValid() {
			out = append(out, a)
		}
	}
	return out
}

func (r *Rules) resolvers(v6 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range r.Resolvers {
		if a.Is6() == v6 {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func (r *Rules) Text() string {
	var b strings.Builder
	line := func(f string, args ...any) { fmt.Fprintf(&b, f+"\n", args...) }
	v4, v6 := r.Exit && r.V4.IsValid(), r.Exit && r.V6.IsValid()
	if v4 {
		line("table <writ-nodns4> const %s", list(append([]netip.Prefix{loopback4, carrierGrade}, r.resolvers(false)...)))
	}
	if v6 {
		line("table <writ-nodns6> const %s", list(append([]netip.Prefix{netip.MustParsePrefix("::1/128"), linkLocal6, r.Network}, r.resolvers(true)...)))
	}
	if v4 {
		for _, br := range r.Bridges {
			for _, p := range br.Subnets {
				if p.Addr().Is4() {
					line("nat on %s inet from %s to any -> %s", r.Tun, p, r.V4)
				}
			}
		}
		line("rdr pass on lo0 inet proto { udp tcp } from any to ! %s port 53 -> %s port %d", loopback4, r.V4, r.DNSPort)
	}
	if v6 {
		line("rdr pass on lo0 inet6 proto { udp tcp } from any to ! ::1 port 53 -> %s port %d", r.V6, r.DNSPort)
	}
	line("pass quick on lo0 all no state")
	for _, a := range r.own() {
		line("block drop out quick on ! %s from %s to any", r.Tun, a)
	}
	if r.Exit {
		line("block drop out quick proto { udp tcp } from any to any port 53 user unknown")
	}
	if v4 {
		line("pass out quick on ! lo0 route-to (lo0 127.0.0.1) inet proto { udp tcp } from any to ! <writ-nodns4> port 53 user != %d keep state", r.Child)
	}
	if v6 {
		line("pass out quick on ! lo0 route-to (lo0 ::1) inet6 proto { udp tcp } from any to ! <writ-nodns6> port 53 user != %d keep state", r.Child)
	}
	line("pass out quick on %s all no state", r.Tun)
	closed := append([]netip.Prefix{carrierGrade, r.Network}, r.Chosen...)
	if r.Exit {
		closed = closed[:2]
		line("pass out quick proto tcp from any to any user %d flags any keep state", r.Child)
		line("pass out quick proto udp from any to any user %d keep state", r.Child)
	} else {
		line("pass out quick proto tcp from any to %s user %d flags any keep state", list(closed), r.Child)
		line("pass out quick proto udp from any to %s user %d keep state", list(closed), r.Child)
	}
	line("block drop out quick from any to %s", list(closed))
	to := "any"
	if r.V4.IsValid() {
		to = "! " + r.V4.String()
	}
	line("pass in quick on ! %s inet proto icmp from %s to %s icmp-type { unreach timex } no state", r.Tun, carrierGrade, to)
	if own := r.own(); len(own) > 0 {
		line("block drop in quick on ! %s from any to %s", r.Tun, list(own))
	}
	line("block drop in quick on ! %s from %s to any", r.Tun, list([]netip.Prefix{r.Network, carrierGrade}))
	if !r.Exit {
		return b.String()
	}
	for _, br := range r.Bridges {
		for _, p := range br.Subnets {
			line("pass out quick on %s from any to %s no state", br.Name, p)
		}
	}
	line("pass out quick inet proto udp from any port 68 to any port 67 user root keep state")
	line("pass out quick inet6 proto udp from any port 546 to ff02::1:2 port 547 user root keep state")
	line("pass out quick inet6 proto icmp6 from any to any icmp6-type { 133 135 136 143 } no state")
	line("block drop out quick all")
	return b.String()
}
