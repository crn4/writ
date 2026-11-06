package pf

import (
	"net/netip"
	"strings"
	"testing"
)

func rules() Rules {
	return Rules{Tun: "utun7", Child: 501, Network: netip.MustParsePrefix("fd01:203:405::/48"), V4: netip.MustParseAddr("100.64.0.9"),
		V6: netip.MustParseAddr("fd01:203:405::9"), Chosen: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}, DNSPort: 53,
		Resolvers: []netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2620:fe::fe")},
		Bridges:   []Bridge{{Name: "bridge100", Subnets: []netip.Prefix{netip.MustParsePrefix("192.168.64.0/24")}}}}
}

const guard = `pass quick on lo0 all no state
block drop out quick on ! utun7 from fd01:203:405::9 to any
block drop out quick on ! utun7 from 100.64.0.9 to any
pass out quick on utun7 all no state
pass out quick proto tcp from any to { 100.64.0.0/10 fd01:203:405::/48 10.20.0.0/16 } user 501 flags any keep state
pass out quick proto udp from any to { 100.64.0.0/10 fd01:203:405::/48 10.20.0.0/16 } user 501 keep state
block drop out quick from any to { 100.64.0.0/10 fd01:203:405::/48 10.20.0.0/16 }
pass in quick on ! utun7 inet proto icmp from 100.64.0.0/10 to ! 100.64.0.9 icmp-type { unreach timex } no state
block drop in quick on ! utun7 from any to { fd01:203:405::9 100.64.0.9 }
block drop in quick on ! utun7 from { fd01:203:405::/48 100.64.0.0/10 } to any
`

const unpinned = `pass quick on lo0 all no state
pass out quick on utun7 all no state
pass out quick proto tcp from any to { 100.64.0.0/10 fd01:203:405::/48 } user 501 flags any keep state
pass out quick proto udp from any to { 100.64.0.0/10 fd01:203:405::/48 } user 501 keep state
block drop out quick from any to { 100.64.0.0/10 fd01:203:405::/48 }
pass in quick on ! utun7 inet proto icmp from 100.64.0.0/10 to any icmp-type { unreach timex } no state
block drop in quick on ! utun7 from { fd01:203:405::/48 100.64.0.0/10 } to any
`

const exit = `table <writ-nodns4> const { 127.0.0.0/8 100.64.0.0/10 9.9.9.9/32 }
table <writ-nodns6> const { ::1/128 fe80::/10 fd01:203:405::/48 2620:fe::fe/128 }
nat on utun7 inet from 192.168.64.0/24 to any -> 100.64.0.9
rdr pass on lo0 inet proto { udp tcp } from any to ! 127.0.0.0/8 port 53 -> 100.64.0.9 port 53
rdr pass on lo0 inet6 proto { udp tcp } from any to ! ::1 port 53 -> fd01:203:405::9 port 53
pass quick on lo0 all no state
block drop out quick on ! utun7 from fd01:203:405::9 to any
block drop out quick on ! utun7 from 100.64.0.9 to any
block drop out quick proto { udp tcp } from any to any port 53 user unknown
pass out quick on ! lo0 route-to (lo0 127.0.0.1) inet proto { udp tcp } from any to ! <writ-nodns4> port 53 user != 501 keep state
pass out quick on ! lo0 route-to (lo0 ::1) inet6 proto { udp tcp } from any to ! <writ-nodns6> port 53 user != 501 keep state
pass out quick on utun7 all no state
pass out quick proto tcp from any to any user 501 flags any keep state
pass out quick proto udp from any to any user 501 keep state
block drop out quick from any to { 100.64.0.0/10 fd01:203:405::/48 }
pass in quick on ! utun7 inet proto icmp from 100.64.0.0/10 to ! 100.64.0.9 icmp-type { unreach timex } no state
block drop in quick on ! utun7 from any to { fd01:203:405::9 100.64.0.9 }
block drop in quick on ! utun7 from { fd01:203:405::/48 100.64.0.0/10 } to any
pass out quick on bridge100 from any to 192.168.64.0/24 no state
pass out quick inet proto udp from any port 68 to any port 67 user root keep state
pass out quick inet6 proto udp from any port 546 to ff02::1:2 port 547 user root keep state
pass out quick inet6 proto icmp6 from any to any icmp6-type { 133 135 136 143 } no state
block drop out quick all
`

const exitNoV4 = `table <writ-nodns6> const { ::1/128 fe80::/10 fd01:203:405::/48 2620:fe::fe/128 }
rdr pass on lo0 inet6 proto { udp tcp } from any to ! ::1 port 53 -> fd01:203:405::9 port 53
pass quick on lo0 all no state
block drop out quick on ! utun7 from fd01:203:405::9 to any
block drop out quick proto { udp tcp } from any to any port 53 user unknown
pass out quick on ! lo0 route-to (lo0 ::1) inet6 proto { udp tcp } from any to ! <writ-nodns6> port 53 user != 501 keep state
pass out quick on utun7 all no state
pass out quick proto tcp from any to any user 501 flags any keep state
pass out quick proto udp from any to any user 501 keep state
block drop out quick from any to { 100.64.0.0/10 fd01:203:405::/48 }
pass in quick on ! utun7 inet proto icmp from 100.64.0.0/10 to any icmp-type { unreach timex } no state
block drop in quick on ! utun7 from any to fd01:203:405::9
block drop in quick on ! utun7 from { fd01:203:405::/48 100.64.0.0/10 } to any
pass out quick on bridge100 from any to 192.168.64.0/24 no state
pass out quick inet proto udp from any port 68 to any port 67 user root keep state
pass out quick inet6 proto udp from any port 546 to ff02::1:2 port 547 user root keep state
pass out quick inet6 proto icmp6 from any to any icmp6-type { 133 135 136 143 } no state
block drop out quick all
`

func TestText(t *testing.T) {
	g := rules()
	g.Bridges = nil
	u := g
	u.V4, u.V6, u.Chosen = netip.Addr{}, netip.Addr{}, nil
	e := rules()
	e.Exit, e.Chosen = true, nil
	n := e
	n.V4 = netip.Addr{}
	withChosen := e
	withChosen.Chosen = rules().Chosen
	for _, c := range []struct {
		name string
		r    Rules
		want string
	}{{"guard", g, guard}, {"unpinned", u, unpinned}, {"exit", e, exit}, {"exit without IPv4", n, exitNoV4}, {"exit ignores chosen prefixes", withChosen, exit}} {
		got := c.r.Text()
		if got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, got, c.want)
		}
		if strings.Contains(got, "! {") {
			t.Errorf("%s: a negated list matches every address in pf", c.name)
		}
	}
	withBridges := g
	withBridges.Bridges = rules().Bridges
	if g.Text() != withBridges.Text() {
		t.Error("bridges leaked into the guard")
	}
}

const gateway = `table <writ-local> const { self 255.255.255.255 224.0.0.0/4 192.168.0.255 192.168.64.255 }
scrub in on utun7 inet all fragment reassemble
scrub in on en0 inet proto { udp icmp } all fragment reassemble
scrub in on utun8 inet proto { udp icmp } all fragment reassemble
scrub in on bridge100 inet proto { udp icmp } all fragment reassemble
nat on en0 inet tagged WRIT_FWD -> (en0:0)
nat on utun8 inet tagged WRIT_FWD -> (utun8:0)
nat on bridge100 inet tagged WRIT_FWD -> (bridge100:0)
pass quick on lo0 all no state
pass in on utun7 inet from 100.64.0.0/10 to any tag WRIT_FWD no state
pass in quick on utun7 inet from 100.64.0.0/10 to ! <writ-local> tag WRIT_FWD no state
block drop out quick on ! utun7 inet from 100.64.0.0/10 to any tagged WRIT_FWD
block drop out quick on ! utun7 inet from 100.64.0.0/10 to any fragment
block drop out quick on ! utun7 inet6 from fd01:203:405::/48 to any
block drop out quick on ! utun7 from fd01:203:405::9 to any
block drop out quick on ! utun7 from 100.64.0.9 to any
pass out quick on utun7 all no state
pass out quick proto tcp from any to { 100.64.0.0/10 fd01:203:405::/48 } user 501 flags any keep state
pass out quick proto udp from any to { 100.64.0.0/10 fd01:203:405::/48 } user 501 keep state
block drop out quick from any to { 100.64.0.0/10 fd01:203:405::/48 }
block drop in quick on ! utun7 from any to { fd01:203:405::9 100.64.0.9 }
pass in quick on ! utun7 inet proto icmp from 100.64.0.0/10 to self icmp-type { unreach timex } no state
block drop in quick on ! utun7 from { fd01:203:405::/48 100.64.0.0/10 } to any
pass in quick on en0 inet proto udp from any port 67 to any port 68 no state
block drop in quick on en0 inet from any to ! <writ-local>
pass in quick on utun8 inet proto udp from any port 67 to any port 68 no state
block drop in quick on utun8 inet from any to ! <writ-local>
pass in quick on bridge0 inet proto udp from any port 67 to any port 68 no state
block drop in quick on bridge0 inet from any to ! <writ-local>
block drop in quick on bridge100 from any to { 100.64.0.0/10 fd01:203:405::/48 }
block drop in quick on vmenet0 from any to { 100.64.0.0/10 fd01:203:405::/48 }
`

const gatewayUnlinked = `table <writ-local> const { self 255.255.255.255 224.0.0.0/4 }
pass quick on lo0 all no state
pass out quick on utun all no state
pass out quick proto tcp from any to { 100.64.0.0/10 fd01:203:405::/48 } user 501 flags any keep state
pass out quick proto udp from any to { 100.64.0.0/10 fd01:203:405::/48 } user 501 keep state
block drop out quick from any to { 100.64.0.0/10 fd01:203:405::/48 }
pass in quick on ! utun inet proto icmp from 100.64.0.0/10 to self icmp-type { unreach timex } no state
block drop in quick on ! utun from { fd01:203:405::/48 100.64.0.0/10 } to any
pass in quick on en0 inet proto udp from any port 67 to any port 68 no state
block drop in quick on en0 inet from any to ! <writ-local>
`

const gatewayAlone = `table <writ-local> const { self 255.255.255.255 224.0.0.0/4 }
scrub in on utun7 inet all fragment reassemble
pass quick on lo0 all no state
pass in on utun7 inet from 100.64.0.0/10 to any tag WRIT_FWD no state
pass in quick on utun7 inet from 100.64.0.0/10 to ! <writ-local> tag WRIT_FWD no state
block drop out quick on ! utun7 inet from 100.64.0.0/10 to any tagged WRIT_FWD
block drop out quick on ! utun7 inet from 100.64.0.0/10 to any fragment
block drop out quick on ! utun7 inet6 from fd01:203:405::/48 to any
pass out quick on utun7 all no state
pass out quick proto tcp from any to { 100.64.0.0/10 fd01:203:405::/48 } user 501 flags any keep state
pass out quick proto udp from any to { 100.64.0.0/10 fd01:203:405::/48 } user 501 keep state
block drop out quick from any to { 100.64.0.0/10 fd01:203:405::/48 }
pass in quick on ! utun7 inet proto icmp from 100.64.0.0/10 to self icmp-type { unreach timex } no state
block drop in quick on ! utun7 from { fd01:203:405::/48 100.64.0.0/10 } to any
`

func TestGatewayText(t *testing.T) {
	g := rules()
	g.Chosen, g.Bridges = nil, nil
	g.Gateway = &Gateway{Forward: true, Egress: []string{"en0", "utun8", "bridge100"}, Isolate: []string{"en0", "utun8", "bridge0"}, Virtual: []string{"bridge100", "vmenet0"},
		Broadcasts: []netip.Addr{netip.MustParseAddr("192.168.0.255"), netip.MustParseAddr("192.168.64.255")}}
	u := rules()
	u.Tun, u.V4, u.V6, u.Chosen, u.Bridges = "utun", netip.Addr{}, netip.Addr{}, nil, nil
	u.Gateway = &Gateway{Egress: []string{"en0"}, Isolate: []string{"en0"}}
	a := u
	a.Tun, a.Gateway = "utun7", &Gateway{Forward: true}
	for _, c := range []struct {
		name string
		r    Rules
		want string
	}{{"gateway", g, gateway}, {"before the tunnel is linked", u, gatewayUnlinked}, {"no other interface", a, gatewayAlone}} {
		got := c.r.Text()
		if got != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, got, c.want)
		}
		if strings.Contains(got, "! {") {
			t.Errorf("%s: a negated list matches every address in pf", c.name)
		}
	}
	plain := rules()
	plain.Chosen, plain.Bridges = nil, nil
	if strings.Contains(plain.Text(), "WRIT_FWD") || strings.Contains(plain.Text(), "writ-local") || strings.Contains(plain.Text(), "to self") {
		t.Error("gateway rules without a gateway")
	}
}
