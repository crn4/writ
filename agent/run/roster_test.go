package run

import (
	"net/http"
	"net/netip"
	"slices"
	"testing"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/reach"
	"github.com/crn4/writ/agent/roster"
)

func TestRosterReachesRelaysAndReflectors(t *testing.T) {
	a := &Agent{cfg: config.Default(), http: &http.Client{}}
	a.reach = reach.New(reach.Config{})
	if len(a.relayList()) != 0 || len(a.reflectors()) != 0 {
		t.Fatal("relays or reflectors before any anchor list")
	}
	genesis := roster.Entry{URL: "https://198.51.100.1:26660", Reflect: netip.MustParseAddrPort("198.51.100.1:26660"), Relay: netip.MustParseAddrPort("198.51.100.1:26662")}
	added := roster.Entry{URL: "https://203.0.113.2:443", Reflect: netip.MustParseAddrPort("203.0.113.2:443"), Relay: netip.MustParseAddrPort("203.0.113.2:26662"), FromState: true}
	for _, c := range []struct {
		name    string
		entries []roster.Entry
	}{
		{"the genesis anchor", []roster.Entry{genesis}},
		{"an anchor added", []roster.Entry{genesis, added}},
		{"the genesis anchor removed", []roster.Entry{added}},
	} {
		r := &roster.Roster{Entries: c.entries}
		a.useRoster(r)
		if !slices.Equal(a.relayList(), r.Relays()) || !slices.Equal(a.reflectors(), r.Reflectors()) {
			t.Fatalf("%s: relays %v, reflectors %v", c.name, a.relayList(), a.reflectors())
		}
	}
}
