package cli

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/state"
)

func addressless(s *state.State) bool {
	return slices.ContainsFunc(s.Control().Anchors, func(a state.Anchor) bool { return a.Endpoint.Port == 0 })
}

func stateURLs(s *state.State) []string {
	var out []string
	for i := range s.Control().Anchors {
		if ep := &s.Control().Anchors[i].Endpoint; ep.Port != 0 {
			out = append(out, serviceURL(ep))
		}
	}
	return out
}

func rosterURLs(s *state.State, boot []string) []string {
	addressed := stateURLs(s)
	if !addressless(s) {
		return addressed
	}
	var out []string
	for _, u := range boot {
		if !slices.Contains(addressed, u) && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return append(out, addressed...)
}

func rosterAnchors(s *state.State, boot []bundle.Anchor) []bundle.Anchor {
	port := sharedRelayPort(boot)
	addressed := stateURLs(s)
	var out []bundle.Anchor
	for _, u := range rosterURLs(s, urlsOf(boot)) {
		a := bundle.Anchor{URL: u}
		if i := slices.IndexFunc(boot, func(b bundle.Anchor) bool { return b.URL == u }); i >= 0 && boot[i].Relay != "" {
			a.Relay = boot[i].Relay
		} else if ap, err := netip.ParseAddrPort(strings.TrimPrefix(u, "https://")); err == nil && port != 0 && slices.Contains(addressed, u) {
			a.Relay = netip.AddrPortFrom(ap.Addr(), port).String()
		}
		out = append(out, a)
	}
	return out
}

func urlsOf(as []bundle.Anchor) []string {
	out := make([]string, len(as))
	for i := range as {
		out[i] = as[i].URL
	}
	return out
}

func sharedRelayPort(as []bundle.Anchor) uint16 {
	var port uint16
	for _, a := range as {
		if a.Relay == "" {
			continue
		}
		r, err := netip.ParseAddrPort(a.Relay)
		if err != nil || port != 0 && r.Port() != port {
			return 0
		}
		port = r.Port()
	}
	return port
}
