package tunnel

import (
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
)

type sources struct {
	mu   sync.Mutex
	seen map[string]netip.Addr
}

func (s *sources) Received(b []byte) bool {
	var src netip.Addr
	var body []byte
	switch {
	case len(b) >= 28 && b[0]>>4 == 4:
		src, body = netip.AddrFrom4([4]byte(b[12:16])), b[28:]
	case len(b) >= 48 && b[0]>>4 == 6:
		src, body = netip.AddrFrom16([16]byte(b[8:24])), b[48:]
	default:
		return true
	}
	s.mu.Lock()
	s.seen[string(body)] = src
	s.mu.Unlock()
	return true
}

func (s *sources) Outbound([]byte) bool { return true }
func (s *sources) Swap(*filter.View)    {}

func (s *sources) got(payload string) (netip.Addr, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.seen[payload]
	return a, ok
}

type sendCase struct {
	name string
	from *node
	src  netip.Addr
	want bool
}

func TestASourceReachesTheNodeOnlyFromItsOwnPeer(t *testing.T) {
	e := ends{}
	rec := &sources{seen: map[string]netip.Addr{}}
	ip4 := func(b ...byte) netip.Addr { return netip.AddrFrom4([4]byte(b)) }
	mine := netip.AddrFrom4(v4(1))
	internet6 := netip.MustParseAddr("2001:db8::7")
	me := newNode(t, 1, rec, e, mine)
	behindA, behindB := ip4(10, 1, 0, 5), ip4(10, 2, 0, 5)
	n2 := newNode(t, 2, open{}, e, netip.AddrFrom4(v4(2)), ip(10))
	a := newNode(t, 3, open{}, e, behindA, behindB, netip.AddrFrom4(v4(2)))
	b := newNode(t, 4, open{}, e, behindB)
	exit := newNode(t, 5, open{}, e, ip(2), netip.AddrFrom4(v4(2)), ip4(198, 51, 100, 7), internet6, ip(10), ip(77), netip.AddrFrom4(v4(77)), ip4(127, 0, 0, 9))
	ma := newNode(t, 10, open{}, e)
	mb := newNode(t, 11, open{}, e, ip(10))
	for _, n := range []*node{n2, a, b, exit, ma, mb} {
		if err := n.tun.Apply(plan4(n, me), policy{}); err != nil {
			t.Fatal(err)
		}
	}
	both := func(c *dataplane.Config) *dataplane.Config {
		c.HasIPv4, c.IPv4 = true, v4(1)
		for i := range c.Peers {
			c.Peers[i].HasIPv4, c.Peers[i].IPv4 = true, v4(c.Peers[i].Node)
		}
		c.Index()
		return c
	}
	sent := 0
	send := func(from *node, src netip.Addr) bool {
		t.Helper()
		dst := ip(1)
		if src.Is4() {
			dst = mine
		}
		c, err := from.net.DialUDPAddrPort(netip.AddrPortFrom(src, 4000), netip.AddrPortFrom(dst, 53))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		sent++
		payload := strconv.Itoa(sent) + "@" + src.String()
		for range 3 {
			c.Write([]byte(payload))
			for end := time.Now().Add(slow * 300 * time.Millisecond); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				if got, ok := rec.got(payload); ok {
					return got == src
				}
			}
		}
		return false
	}
	check := func(stage string, cases []sendCase) {
		t.Helper()
		for _, c := range cases {
			if got := send(c.from, c.src); got != c.want {
				t.Errorf("%s, %s: delivered %v, want %v", stage, c.name, got, c.want)
			}
		}
	}

	routed := both(withMembers(routedPlan(me, []*node{n2, a, b}, map[*node][]string{a: {"10.1.0.0/16"}, b: {"10.2.0.0/16"}}), ma, mb))
	if err := me.tun.Apply(routed, policy{}); err != nil {
		t.Fatal(err)
	}
	check("two gateways", []sendCase{
		{"an address behind the gateway that routes it", b, behindB, true},
		{"an address behind the first gateway from it", a, behindA, true},
		{"that address from the other gateway", a, behindB, false},
		{"a peer's own address", n2, netip.AddrFrom4(v4(2)), true},
		{"a gateway with a peer's address", a, netip.AddrFrom4(v4(2)), false},
		{"a member's own address", ma, ip(10), true},
		{"another member with that address", mb, ip(10), false},
		{"the other member's own address", mb, ip(11), true},
		{"a node with a member's address", n2, ip(10), false},
	})

	exitPlan := both(withMembers(exitPlan(me, []*node{n2, exit}, exit), ma))
	if err := me.tun.Apply(exitPlan, policy{}); err != nil {
		t.Fatal(err)
	}
	check("an exit gateway", []sendCase{
		{"an address on the Internet", exit, ip4(198, 51, 100, 7), true},
		{"an IPv6 address on the Internet", exit, internet6, true},
		{"another peer's /128", exit, ip(2), false},
		{"another peer's /32", exit, netip.AddrFrom4(v4(2)), false},
		{"a member's /128", exit, ip(10), false},
		{"a network address of no peer", exit, ip(77), false},
		{"an address in 100.64.0.0/10 of no peer", exit, netip.AddrFrom4(v4(77)), false},
		{"a loopback address", exit, ip4(127, 0, 0, 9), false},
		{"the peer's own /32", n2, netip.AddrFrom4(v4(2)), true},
		{"the member's own /128", ma, ip(10), true},
	})
}
