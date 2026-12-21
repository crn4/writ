package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/state"
)

func addressless(s *state.State) bool {
	return slices.ContainsFunc(s.Control().Anchors, func(a state.Anchor) bool { return a.Endpoint.Port == 0 })
}

func rosterURLs(s *state.State, rpc []string) []string { return roster.URLs(s, rpc) }

func rosterAnchors(s *state.State, anchors []bundle.Anchor) ([]bundle.Anchor, error) {
	entries, err := bundle.CheckAnchors(anchors)
	if err != nil {
		return nil, err
	}
	boot := make([]roster.Boot, len(entries))
	var port uint16
	for i := range entries {
		boot[i].URL, boot[i].Relay = entries[i].URL, entries[i].Relay
		if entries[i].Relay.IsValid() {
			port = entries[i].Relay.Port()
		}
	}
	return bundleOf(roster.Build(s, boot, port)), nil
}

func stateAnchors(s *state.State, relays string) ([]bundle.Anchor, error) {
	var port uint16
	for i, r := range strings.Split(relays, ",") {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		a, err := bundle.CheckRelay(r)
		if err != nil {
			return nil, fmt.Errorf("relay %d (%q): %w", i+1, r, err)
		}
		if port != 0 && a.Port() != port {
			return nil, bundle.ErrRelayPort
		}
		port = a.Port()
	}
	return bundleOf(roster.Build(s, nil, port)), nil
}

func bundleOf(r roster.Roster) []bundle.Anchor {
	out := make([]bundle.Anchor, len(r.Entries))
	for i := range r.Entries {
		out[i].URL = r.Entries[i].URL
		if e := &r.Entries[i]; e.Relay.IsValid() {
			out[i].Relay = e.Relay.String()
		}
	}
	return out
}
