package run

import (
	"net/http"
	"net/netip"
	"slices"
	"testing"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/member"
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
	added := roster.Entry{URL: "https://203.0.113.2:443", Reflect: netip.MustParseAddrPort("203.0.113.2:443"), Relay: netip.MustParseAddrPort("203.0.113.2:26662")}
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

type fakeRoster struct {
	r  *roster.Roster
	on func(*roster.Roster)
}

func (f *fakeRoster) Roster() *roster.Roster              { return f.r }
func (f *fakeRoster) SetOnRoster(on func(*roster.Roster)) { f.on = on }

func (f *fakeRoster) change(r *roster.Roster) {
	f.r = r
	if f.on != nil {
		f.on(r)
	}
}

func TestRosterChangesReachTheAgentAndTheMember(t *testing.T) {
	first := &roster.Roster{Entries: []roster.Entry{{URL: "https://198.51.100.1:26660", Relay: netip.MustParseAddrPort("198.51.100.1:26662")}}}
	next := &roster.Roster{Entries: []roster.Entry{{URL: "https://203.0.113.2:443", Relay: netip.MustParseAddrPort("203.0.113.2:26662")},
		{URL: "https://203.0.113.3:443", Relay: netip.MustParseAddrPort("203.0.113.3:26662")}}}
	a := &Agent{cfg: config.Default(), http: &http.Client{}, moved: make(chan struct{}, 1)}
	a.reach = reach.New(reach.Config{})
	src := &fakeRoster{r: first}
	a.watchRoster(src)
	select {
	case <-a.moved:
	default:
		t.Fatal("the first anchor list does not wake the endpoint round")
	}
	if !slices.Equal(a.relayList(), first.Relays()) {
		t.Fatalf("relays at the start %v", a.relayList())
	}
	src.change(next)
	if !slices.Equal(a.relayList(), next.Relays()) {
		t.Fatalf("relays after a change %v", a.relayList())
	}
	select {
	case <-a.moved:
	default:
		t.Fatal("a change of the anchors does not wake the endpoint round")
	}
	var got []member.Anchor
	members := &fakeRoster{r: first}
	if first := watchMembers(members, func(as []member.Anchor) { got = as }, &http.Client{}, 1<<20); len(first) != 1 {
		t.Fatalf("the member directory starts with %d anchors", len(first))
	}
	members.change(next)
	if len(got) != 2 {
		t.Fatalf("the member directory has %d anchors after a change", len(got))
	}
}
