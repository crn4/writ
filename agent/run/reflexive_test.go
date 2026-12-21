package run

import (
	"net/netip"
	"testing"

	"github.com/crn4/writ/agent/reach"
)

func TestReflexiveHold(t *testing.T) {
	a := netip.MustParseAddrPort("198.51.100.7:51820")
	b := netip.MustParseAddrPort("198.51.100.9:51820")
	sym := netip.MustParseAddrPort("198.51.100.7:40000")
	none := netip.AddrPort{}
	wifi := []reach.Interface{{Name: "en0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}}}
	moved := []reach.Interface{{Name: "en0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.7.5")}}}
	type step struct {
		none bool
		got  []netip.AddrPort
		ifcs []reach.Interface
		want netip.AddrPort
		sym  bool
	}
	silent := []netip.AddrPort{none, none, none}
	for _, c := range []struct {
		name  string
		hold  int
		steps []step
	}{
		{name: "silence holds the last address for the hold, then drops it", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a, none}, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: none},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "an answer restarts the hold", hold: 1, steps: []step{
			{got: []netip.AddrPort{a}, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: a},
			{got: []netip.AddrPort{none, a}, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "an answer with another address takes effect at once", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: []netip.AddrPort{b, none}, ifcs: wifi, want: b},
			{got: silent, ifcs: wifi, want: b},
		}},
		{name: "a symmetric answer drops the address at once", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: []netip.AddrPort{a, sym}, ifcs: wifi, want: none, sym: true},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "changed interfaces drop the held address", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: silent, ifcs: moved, want: none},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "after changed interfaces a new answer is held on the new interfaces", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: []netip.AddrPort{b, b}, ifcs: moved, want: b},
			{got: silent, ifcs: moved, want: b},
			{got: silent, ifcs: moved, want: b},
			{got: silent, ifcs: moved, want: none},
		}},
		{name: "answers without a majority drop the address at once", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{got: []netip.AddrPort{a, b}, ifcs: wifi, want: none},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "a round without reflectors forgets the address", hold: 2, steps: []step{
			{got: []netip.AddrPort{a, a}, ifcs: wifi, want: a},
			{none: true, ifcs: wifi, want: none},
			{got: silent, ifcs: wifi, want: none},
		}},
		{name: "nothing is held before the first answer", hold: 2, steps: []step{
			{got: silent, ifcs: wifi, want: none},
			{got: nil, ifcs: wifi, want: none},
		}},
		{name: "a zero hold publishes only answers", hold: 0, steps: []step{
			{got: []netip.AddrPort{a}, ifcs: wifi, want: a},
			{got: silent, ifcs: wifi, want: none},
		}},
	} {
		var h reflexHold
		for i, s := range c.steps {
			reflectors := len(s.got)
			if s.none {
				reflectors = 0
			}
			got, sym := h.next(reflectors, s.got, s.ifcs, c.hold)
			if got != s.want || sym != s.sym {
				t.Fatalf("%s: round %d gives %v (symmetric %v), want %v (symmetric %v)", c.name, i, got, sym, s.want, s.sym)
			}
		}
	}
}
