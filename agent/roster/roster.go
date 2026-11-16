package roster

import (
	"net/netip"
	"slices"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

type Boot struct {
	URL     string
	Reflect netip.AddrPort
	Relay   netip.AddrPort
}

type Entry struct {
	Anchor    op.KeyID
	URL       string
	Reflect   netip.AddrPort
	Relay     netip.AddrPort
	FromState bool
}

type Roster struct {
	Entries []Entry
	Ignored int
}

func FromConfig(anchors []config.Anchor) []Boot {
	out := make([]Boot, len(anchors))
	for i := range anchors {
		a := &anchors[i]
		out[i].URL = a.URL
		out[i].Reflect, _ = netip.ParseAddrPort(a.Reflect)
		out[i].Relay, _ = netip.ParseAddrPort(a.Relay)
	}
	return out
}

func Build(s *state.State, boot []Boot, relayPort uint16) Roster {
	set := s.Control().Anchors
	var out Roster
	addressless := false
	for i := range set {
		addressless = addressless || set[i].Endpoint.Port == 0
	}
	var addressed []Entry
	for i := range set {
		e := &set[i].Endpoint
		if e.Port == 0 {
			continue
		}
		ip := Addr(e.Addr)
		en := Entry{Anchor: s.Key(set[i].Freshness).ID, URL: ServiceURL(ip, e.Port), Reflect: netip.AddrPortFrom(ip, e.Port), FromState: true}
		if relayPort != 0 {
			en.Relay = netip.AddrPortFrom(ip, relayPort)
		}
		addressed = append(addressed, en)
	}
	if addressless {
		for _, b := range boot {
			if !slices.ContainsFunc(addressed, func(e Entry) bool { return e.URL == b.URL }) && !slices.ContainsFunc(out.Entries, func(e Entry) bool { return e.URL == b.URL }) {
				out.Entries = append(out.Entries, Entry{URL: b.URL, Reflect: b.Reflect, Relay: b.Relay})
			}
		}
	} else {
		out.Ignored = len(boot)
	}
	out.Entries = append(out.Entries, addressed...)
	return out
}

func Addr(a op.Address) netip.Addr {
	if a.Size == 4 {
		return netip.AddrFrom4([4]byte(a.Addr[:4]))
	}
	return netip.AddrFrom16(a.Addr)
}

func ServiceURL(ip netip.Addr, port uint16) string {
	return "https://" + netip.AddrPortFrom(ip, port).String()
}

func (r *Roster) URLs() []string {
	out := make([]string, len(r.Entries))
	for i := range r.Entries {
		out[i] = r.Entries[i].URL
	}
	return out
}

func (r *Roster) Reflectors() []netip.AddrPort {
	return r.addrs(func(e *Entry) netip.AddrPort { return e.Reflect })
}

func (r *Roster) Relays() []netip.AddrPort {
	return r.addrs(func(e *Entry) netip.AddrPort { return e.Relay })
}

func (r *Roster) addrs(field func(*Entry) netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for i := range r.Entries {
		if a := field(&r.Entries[i]); a.IsValid() && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

func (r *Roster) Same(o *Roster) bool {
	return o != nil && r.Ignored == o.Ignored && slices.Equal(r.Entries, o.Entries)
}
