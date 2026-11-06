package mobile

import (
	"encoding/hex"
	"net/netip"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/dns"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const pending = "not checked yet"

type Route struct {
	Gateway string `json:"gateway"`
	Name    string `json:"name,omitempty"`
	Prefix  string `json:"prefix"`
	State   string `json:"state"`
}

type named struct {
	id   op.KeyID
	name string
}

type view struct {
	chosen     []dataplane.Choice
	states     []dataplane.ChoiceState
	names      []named
	candidates []Route
}

func gatewayName(s *state.State, id op.KeyID) string {
	kid, ok := s.KeyByID(id)
	if !ok || s.Key(kid).Role != state.RoleNode {
		return ""
	}
	name, _ := dns.Name(s, state.FID(s.Key(kid).Owner))
	return name
}

func newView(s *state.State, t *access.Table, c *dataplane.Config, choice []dataplane.Choice) *view {
	v := &view{chosen: choice, states: c.Explain(s, t, choice)}
	for i := range choice {
		v.name(s, choice[i].Gateway)
	}
	self := s.Node(c.Self)
	var pairs []dataplane.Choice
	for j := range c.Peers {
		f := c.Peers[j].Node
		n := s.Node(f)
		if !self.Personal || !n.Personal || n.Subject != self.Subject {
			continue
		}
		id := s.Key(n.Key).ID
		for _, r := range t.Routes(f) {
			pair := dataplane.Choice{Gateway: id, Prefix: r}
			if r.Size == 4 && dataplane.CheckChoice(s.Params().NetworkPrefix, []dataplane.Choice{pair}, 1) == nil && !overlapsChosen(choice, &pair) {
				pairs = append(pairs, pair)
			}
		}
	}
	states := c.Explain(s, t, pairs)
	for i := range pairs {
		v.candidates = append(v.candidates, Route{Gateway: hex.EncodeToString(pairs[i].Gateway[:]), Name: v.name(s, pairs[i].Gateway),
			Prefix: prefixString(pairs[i].Prefix), State: states[i].String()})
	}
	return v
}

func overlapsChosen(choice []dataplane.Choice, pair *dataplane.Choice) bool {
	for i := range choice {
		if choice[i] == *pair {
			continue
		}
		if _, ok := access.Overlap(&choice[i].Prefix, &pair.Prefix); ok {
			return true
		}
	}
	return false
}

func (v *view) name(s *state.State, id op.KeyID) string {
	for i := range v.names {
		if v.names[i].id == id {
			return v.names[i].name
		}
	}
	n := gatewayName(s, id)
	v.names = append(v.names, named{id: id, name: n})
	return n
}

func (v *view) lookup(id op.KeyID) string {
	for i := range v.names {
		if v.names[i].id == id {
			return v.names[i].name
		}
	}
	return ""
}

func (v *view) status(choice []dataplane.Choice) ([]Route, []Route) {
	out := make([]Route, len(choice))
	for i := range choice {
		ch := &choice[i]
		out[i] = Route{Gateway: hex.EncodeToString(ch.Gateway[:]), Prefix: prefixString(ch.Prefix), State: pending}
		if v == nil {
			continue
		}
		out[i].Name = v.lookup(ch.Gateway)
		for j := range v.chosen {
			if v.chosen[j] == *ch {
				out[i].State = v.states[j].String()
				break
			}
		}
	}
	if v == nil {
		return out, nil
	}
	return out, v.candidates
}

func prefixString(p op.Prefix) string { return dataplane.NetPrefix(p).String() }

func ownIPv4(s *state.State, node op.KeyID) *netip.Addr {
	var a netip.Addr
	kid, ok := s.KeyByID(node)
	if ok && s.Key(kid).Role == state.RoleNode {
		if n := s.Node(state.FID(s.Key(kid).Owner)); n.HasIPv4 {
			a = netip.AddrFrom4(n.IPv4)
		}
	}
	return &a
}
