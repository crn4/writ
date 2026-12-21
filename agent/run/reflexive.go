package run

import (
	"net/netip"
	"slices"

	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/reflex"
)

type reflexHold struct {
	addr  netip.AddrPort
	ifcs  []reach.Interface
	quiet int
}

func (h *reflexHold) next(reflectors int, got []netip.AddrPort, ifcs []reach.Interface, hold int) (netip.AddrPort, bool) {
	if slices.ContainsFunc(got, netip.AddrPort.IsValid) {
		refl, sym := reflex.Classify(got)
		h.addr, h.quiet = refl, 0
		h.ifcs = append(h.ifcs[:0], ifcs...)
		return refl, sym
	}
	if reflectors > 0 && h.addr.IsValid() && h.quiet < hold && slices.EqualFunc(h.ifcs, ifcs, sameInterface) {
		h.quiet++
		return h.addr, false
	}
	h.addr, h.quiet = netip.AddrPort{}, 0
	return netip.AddrPort{}, false
}
