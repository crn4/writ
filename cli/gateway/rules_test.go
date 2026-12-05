package gateway

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/crn4/writ/authz"
)

const netstatHead = "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n"

func TestProposeRules(t *testing.T) {
	for _, c := range []struct {
		name, netstat, scutil string
		routes                []string
		dns, dropped          string
	}{
		{"a cloned route is not a network",
			"10.1/16 10.1.0.1 UGSc utun4\n8.8.8.8 10.1.0.1 UGHW3I utun4 9\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "10.1.0.53", "none"},
		{"a link-layer or multicast entry is not a network",
			"10.1/16 10.1.0.1 UGSc utun4\n10.2.0.7 link#31 UHLc utun4\n10.3/16 link#31 UmCS utun4\n",
			"",
			[]string{"10.1.0.0/16@utun4"}, "none", "none"},
		{"a server the Mac reaches outside the VPN is left out",
			"10.1/16 10.1.0.1 UGSc utun4\n10.1.0.99/32 192.168.0.1 UGSc en0\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n  nameserver[1] : 10.1.0.99\n\nresolver #2\n  domain : corp.example\n  nameserver[0] : 10.1.0.99\n  nameserver[1] : 10.1.0.53\n  if_index : 31 (utun4)\n",
			[]string{"10.1.0.0/16@utun4"}, "10.1.0.53", "10.1.0.99"},
		{"a server outside the offered networks is left out, also when writ's tunnel routes it",
			"10.1/16 10.1.0.1 UGSc utun4\n8.8.8.8/32 10.1.0.1 UGSc utun6\n",
			"resolver #1\n  nameserver[0] : 8.8.8.8\n  nameserver[1] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "10.1.0.53", "8.8.8.8"},
		{"a VPN resolver on another port is not offered",
			"10.1/16 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  domain : corp.example\n  nameserver[0] : 10.1.0.60\n  if_index : 31 (utun4)\n  port : 5353\n\nresolver #2\n  domain : other.example\n  nameserver[0] : 10.1.0.53\n  if_index : 31 (utun4)\n  port : 53\n",
			[]string{"10.1.0.0/16@utun4"}, "10.1.0.53", "none"},
		{"a route listed twice is one network",
			"10.1/16 10.1.0.1 UGSc utun4\n10.1/16 10.1.0.1 UGSc utun4\n10.1.2/24 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "10.1.0.53", "none"},
		{"a network on two VPNs is offered once",
			"10.1/16 10.1.0.1 UGSc utun10\n10.1/16 10.1.0.1 UGSc utun4\n",
			"",
			[]string{"10.1.0.0/16@utun10"}, "none", "none"},
		{"a server on a network two VPNs route is left out, utun10 first",
			"10.1/16 10.1.0.1 UGSc utun10\n10.1/16 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun10"}, "none", "10.1.0.53"},
		{"a server on a network two VPNs route is left out, utun4 first",
			"10.1/16 10.1.0.1 UGSc utun4\n10.1/16 10.1.0.1 UGSc utun10\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun10"}, "none", "10.1.0.53"},
		{"a server on a network a VPN and the LAN route is left out, the VPN first",
			"10.1/16 10.1.0.1 UGSc utun4\n10.1/16 192.168.0.1 UGSc en0\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "none", "10.1.0.53"},
		{"a server on a network a VPN and the LAN route is left out, the LAN first",
			"10.1/16 192.168.0.1 UGSc en0\n10.1/16 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "none", "10.1.0.53"},
		{"a server on a network a VPN routes and the LAN lists scoped is left out, the VPN first",
			"10.1/16 10.1.0.1 UGSc utun4\n10.1/16 link#14 UCSI en0\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "none", "10.1.0.53"},
		{"a server on a network a VPN routes and the LAN lists scoped is left out, the LAN first",
			"10.1/16 link#14 UCSI en0\n10.1/16 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "none", "10.1.0.53"},
		{"a server on a network two VPNs route, one of them scoped, is left out, the scoped first",
			"10.1/16 10.1.0.1 UGScI utun5\n10.1/16 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "none", "10.1.0.53"},
		{"a server on a network two VPNs route, one of them scoped, is left out, the unscoped first",
			"10.1/16 10.1.0.1 UGSc utun4\n10.1/16 10.1.0.1 UGScI utun5\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "none", "10.1.0.53"},
		{"a host route through one of two VPNs settles the server, the network on utun10 first",
			"10.1/16 10.1.0.1 UGSc utun10\n10.1/16 10.1.0.1 UGSc utun4\n10.1.0.53/32 10.1.0.1 UGSc utun10\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun10"}, "10.1.0.53", "none"},
		{"a host route through one of two VPNs settles the server, the network on utun4 first",
			"10.1.0.53/32 10.1.0.1 UGSc utun10\n10.1/16 10.1.0.1 UGSc utun4\n10.1/16 10.1.0.1 UGSc utun10\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun10"}, "10.1.0.53", "none"},
		{"a server behind a shorter LAN route listed first is reached through the VPN",
			"10/8 192.168.0.1 UGSc en0\n10.1/16 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "10.1.0.53", "none"},
		{"unroutable networks through a VPN are left out",
			"0/8 10.1.0.1 UGSc utun4\n240/4 10.1.0.1 UGSc utun4\n255.255.255.255/32 10.1.0.1 UGSc utun4\n127/8 10.1.0.1 UGSc utun4\n10.1/16 10.1.0.1 UGSc utun4\n",
			"",
			[]string{"10.1.0.0/16@utun4"}, "none", "none"},
		{"only numbered utun interfaces are VPNs",
			"10.1/16 10.1.0.1 UGSc utun4\n10.2/16 10.1.0.1 UGSc utun\n10.3/16 10.1.0.1 UGSc utunx\n10.4/16 10.1.0.1 UGSc tun5\n10.5/16 10.1.0.1 UGSc utun70000\n",
			"",
			[]string{"10.1.0.0/16@utun4"}, "none", "none"},
		{"a loopback server is not listed as left out",
			"10.1/16 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  nameserver[0] : 127.0.0.1\n  nameserver[1] : 10.1.0.53\n  nameserver[2] : 192.168.0.1\n",
			[]string{"10.1.0.0/16@utun4"}, "10.1.0.53", "192.168.0.1"},
		{"a mapped IPv4 server is an IPv4 server",
			"10.1/16 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  nameserver[0] : ::ffff:10.1.0.53\n",
			[]string{"10.1.0.0/16@utun4"}, "10.1.0.53", "none"},
		{"an empty line ends a resolver",
			"10.1/16 10.1.0.1 UGSc utun4\n",
			"resolver #1\n  nameserver[0] : 10.1.0.53\n\n  nameserver[1] : 10.1.0.54\n",
			[]string{"10.1.0.0/16@utun4"}, "10.1.0.53", "none"},
		{"no routes before the header",
			"10.9/16 10.1.0.1 UGSc utun4\nDestination Gateway Flags Netif\n10.1/16 10.1.0.1 UGSc utun4\n",
			"",
			[]string{"10.1.0.0/16@utun4"}, "none", "none"},
	} {
		netstat := c.netstat
		if c.name != "no routes before the header" {
			netstat = netstatHead + netstat
		}
		p := Propose(ParseNetstat([]byte(netstat)), "utun6", ParseScutil([]byte(c.scutil)), testULA)
		if got := prefixStrings(p.Routes); !slices.Equal(got, c.routes) {
			t.Errorf("%s: routes %v, want %v", c.name, got, c.routes)
		}
		if addrList(p.DNS) != c.dns || addrList(p.Dropped) != c.dropped {
			t.Errorf("%s: dns %v, dropped %v", c.name, p.DNS, p.Dropped)
		}
		prefixes, dns, err := p.Fact()
		if err != nil {
			t.Errorf("%s: no Route: %v", c.name, err)
		} else if !authz.RouteDNS(prefixes, dns, testULA) {
			t.Errorf("%s: the chain refuses the DNS servers %v", c.name, dns)
		}
	}
}

func TestParseNetstatFlags(t *testing.T) {
	rs := ParseNetstat([]byte(netstatHead + "10.4 10.1.0.1 UGHS utun4\n10.5/16 10.1.0.1 UGSc utun4\n8.8.8.8 10.1.0.1 UGHW3I utun4 9\n10.2.0.7 link#31 UHLc utun4\n10.3/16 link#31 UmCS utun4\n10.6.0.1/16 10.1.0.1 UGSc utun4\n"))
	if got := prefixStrings(rs); !slices.Equal(got, []string{"10.4.0.0/32@utun4", "10.5.0.0/16@utun4"}) {
		t.Fatalf("routes %v", got)
	}
}

func TestParseIfconfigNameWithASpace(t *testing.T) {
	ifcs := ParseIfconfig([]byte("utun4: flags=8051<UP> mtu 1380\n\tinet 10.1.0.2 --> 10.1.0.1 netmask 0xffffffff\nbad name: flags=8051<UP> mtu 1380\n\tinet 10.7.0.2 --> 10.7.0.1 netmask 0xffffffff\n"))
	if _, ok := ifcs["bad name"]; ok || TunnelOf(ifcs, netip.MustParseAddr("10.1.0.2")) != "utun4" || TunnelOf(ifcs, netip.MustParseAddr("10.7.0.2")) != "" {
		t.Fatalf("interfaces %v", ifcs)
	}
}
