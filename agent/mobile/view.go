package mobile

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"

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

type Offered struct {
	Prefix string `json:"prefix"`
	State  string `json:"state"`
}

type Gateway struct {
	Gateway  string    `json:"gateway"`
	Name     string    `json:"name,omitempty"`
	On       bool      `json:"on"`
	Blocked  string    `json:"blocked,omitempty"`
	Prefixes []Offered `json:"prefixes"`
}

type named struct {
	id   op.KeyID
	name string
}

type view struct {
	chosen   []dataplane.Choice
	states   []dataplane.ChoiceState
	names    []named
	gateways []Gateway
}

func gatewayName(s *state.State, id op.KeyID) string {
	f, ok := nodeOf(s, id)
	if !ok {
		return ""
	}
	name, _ := dns.Name(s, f)
	return name
}

func newView(s *state.State, t *access.Table, c *dataplane.Config, e *expansion, max int) *view {
	v := &view{chosen: e.list, states: c.Explain(s, t, e.list)}
	v.chosenGateways(s, e, max)
	v.offeredGateways(s, t, c, e, max)
	return v
}

func (v *view) chosenGateways(s *state.State, e *expansion, max int) {
	for i := range e.on {
		o := &e.on[i]
		g := Gateway{Gateway: keyString(o.gateway), Name: v.name(s, o.gateway), On: true, Prefixes: make([]Offered, len(o.prefixes))}
		for k := range o.prefixes {
			g.Prefixes[k] = Offered{Prefix: prefixString(o.prefixes[k]), State: v.chosenState(s, e, i, &o.prefixes[k], max)}
		}
		v.gateways = append(v.gateways, g)
	}
}

func (v *view) offeredGateways(s *state.State, t *access.Table, c *dataplane.Config, e *expansion, max int) {
	ula, self := s.Params().NetworkPrefix, s.Key(s.Node(c.Self).Key).ID
	for j := range c.Peers {
		id := s.Key(s.Node(c.Peers[j].Node).Key).ID
		if slices.ContainsFunc(e.on, func(o offer) bool { return o.gateway == id }) {
			continue
		}
		ps := offered(s, t, ula, self, id)
		if len(ps) == 0 {
			continue
		}
		pairs := make([]dataplane.Choice, len(ps))
		for k := range ps {
			pairs[k] = dataplane.Choice{Gateway: id, Prefix: ps[k]}
		}
		states := c.Explain(s, t, pairs)
		g := Gateway{Gateway: keyString(id), Name: v.name(s, id), Blocked: v.blocked(s, e, ps, max), Prefixes: make([]Offered, len(ps))}
		for k := range ps {
			g.Prefixes[k] = Offered{Prefix: prefixString(ps[k]), State: states[k].String()}
		}
		v.gateways = append(v.gateways, g)
	}
}

func (v *view) chosenState(s *state.State, e *expansion, i int, p *op.Prefix, max int) string {
	if q, ok := clash(e.on, i, p); ok {
		return "overlaps " + prefixString(q.Prefix) + " through " + v.display(s, q.Gateway) + "; through neither"
	}
	if errors.Is(e.err, ErrTooMany) {
		return fmt.Sprintf("not used: more than %d prefixes in all", max)
	}
	if e.err != nil {
		return "not used: " + e.err.Error()
	}
	pair := dataplane.Choice{Gateway: e.on[i].gateway, Prefix: *p}
	if k := slices.Index(e.list, pair); k >= 0 {
		return v.states[k].String()
	}
	return pending
}

func (v *view) blocked(s *state.State, e *expansion, ps []op.Prefix, max int) string {
	n := len(ps)
	for i := range e.on {
		n += len(e.on[i].prefixes)
		for _, q := range e.on[i].prefixes {
			for k := range ps {
				if _, ok := access.Overlap(&ps[k], &q); ok {
					return prefixString(ps[k]) + " overlaps " + prefixString(q) + " through " + v.display(s, e.on[i].gateway)
				}
			}
		}
	}
	if n > max {
		return fmt.Sprintf("more than %d prefixes in all", max)
	}
	return ""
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

func (v *view) display(s *state.State, id op.KeyID) string {
	if n := v.name(s, id); n != "" {
		return n
	}
	return keyString(id)[:16]
}

func (v *view) lookup(id op.KeyID) string {
	for i := range v.names {
		if v.names[i].id == id {
			return v.names[i].name
		}
	}
	return ""
}

func (v *view) status(e *expansion, file []op.KeyID) ([]Route, []Gateway) {
	out := make([]Route, len(e.list))
	for i := range e.list {
		ch := &e.list[i]
		out[i] = Route{Gateway: keyString(ch.Gateway), Prefix: prefixString(ch.Prefix), State: pending}
		if v == nil {
			continue
		}
		out[i].Name = v.lookup(ch.Gateway)
		if k := slices.Index(v.chosen, *ch); k >= 0 {
			out[i].State = v.states[k].String()
		}
	}
	var gws []Gateway
	if v != nil {
		gws = slices.Clone(v.gateways)
	}
	for k := range gws {
		gws[k].On = slices.ContainsFunc(file, func(id op.KeyID) bool { return keyString(id) == gws[k].Gateway })
	}
	for _, id := range file {
		h := keyString(id)
		if slices.ContainsFunc(gws, func(g Gateway) bool { return g.Gateway == h }) {
			continue
		}
		g := Gateway{Gateway: h, On: true}
		for i := range out {
			if out[i].Gateway == h {
				g.Prefixes = append(g.Prefixes, Offered{Prefix: out[i].Prefix, State: out[i].State})
			}
		}
		gws = append(gws, g)
	}
	return out, gws
}

func keyString(id op.KeyID) string { return hex.EncodeToString(id[:]) }

func prefixString(p op.Prefix) string { return dataplane.NetPrefix(p).String() }

func ownIPv4(s *state.State, node op.KeyID) *netip.Addr {
	var a netip.Addr
	if f, ok := nodeOf(s, node); ok {
		if n := s.Node(f); n.HasIPv4 {
			a = netip.AddrFrom4(n.IPv4)
		}
	}
	return &a
}
