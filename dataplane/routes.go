package dataplane

import (
	"cmp"
	"errors"
	"net/netip"
	"slices"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/prefix"
	"github.com/crn4/writ/state"
)

var ErrChoice = errors.New("dataplane: invalid route choice")

type Choice struct {
	Gateway op.KeyID
	Prefix  op.Prefix
}

func network(prefix params.ULA) op.Prefix {
	p := op.Prefix{Size: 16, Bits: 48}
	copy(p.Addr[:], prefix[:])
	return p
}

func canonical(p *op.Prefix) bool {
	if !prefix.Valid(*p) {
		return false
	}
	for i := int(p.Bits); i < 8*int(p.Size); i++ {
		if p.Addr[i>>3]&(0x80>>(i&7)) != 0 {
			return false
		}
	}
	for i := int(p.Size); i < len(p.Addr); i++ {
		if p.Addr[i] != 0 {
			return false
		}
	}
	return true
}

func blocked(net, p *op.Prefix) bool {
	if _, ok := access.Overlap(net, p); ok {
		return true
	}
	for _, r := range op.Reserved() {
		if _, ok := access.Overlap(&r, p); ok {
			return true
		}
	}
	for _, r := range op.Unroutable() {
		if _, ok := access.Overlap(&r, p); ok {
			return true
		}
	}
	return false
}

const sentinel = int32(1<<31 - 1)

func excluded(net *op.Prefix) []op.Prefix {
	r, u := op.Reserved(), op.Unroutable()
	return slices.Concat([]op.Prefix{*net}, r[:], u[:])
}

func inside(p, of *op.Prefix) bool {
	n, ok := access.Overlap(p, of)
	return ok && n == *p
}

func without(p op.Prefix, ex []op.Prefix, out []op.Prefix) []op.Prefix {
	for i := range ex {
		if inside(&p, &ex[i]) {
			return out
		}
		if _, ok := access.Overlap(&p, &ex[i]); ok {
			lo, hi := p, p
			lo.Bits++
			hi.Bits++
			hi.Addr[p.Bits>>3] |= 0x80 >> (p.Bits & 7)
			return without(hi, ex, without(lo, ex, out))
		}
	}
	return append(out, p)
}

func Routable(ula params.ULA, p op.Prefix) []op.Prefix {
	n := network(ula)
	return without(p, excluded(&n), nil)
}

func isDefault(p *op.Prefix) bool { return p.Bits == 0 && (p.Size == 4 || p.Size == 16) }

func IsExit(choice []Choice) bool {
	if len(choice) != 2 || choice[0].Gateway != choice[1].Gateway || !isDefault(&choice[0].Prefix) || !isDefault(&choice[1].Prefix) {
		return false
	}
	return choice[0].Prefix.Size != choice[1].Prefix.Size
}

func comparePrefix(a, b *op.Prefix) int {
	if c := cmp.Compare(a.Size, b.Size); c != 0 {
		return c
	}
	for i := range a.Addr {
		if c := cmp.Compare(a.Addr[i], b.Addr[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(a.Bits, b.Bits)
}

func disjoint(ps []op.Prefix) bool {
	slices.SortFunc(ps, func(a, b op.Prefix) int { return comparePrefix(&a, &b) })
	for i := 1; i < len(ps); i++ {
		if _, ok := access.Overlap(&ps[i-1], &ps[i]); ok {
			return false
		}
	}
	return true
}

func CheckChoice(ula params.ULA, choice []Choice, max int) error {
	if len(choice) > max {
		return ErrChoice
	}
	if IsExit(choice) {
		for i := range choice {
			if choice[i].Gateway == (op.KeyID{}) || !canonical(&choice[i].Prefix) {
				return ErrChoice
			}
		}
		return nil
	}
	net := network(ula)
	ps := make([]op.Prefix, len(choice))
	for i := range choice {
		p := &choice[i].Prefix
		if choice[i].Gateway == (op.KeyID{}) || !canonical(p) || blocked(&net, p) {
			return ErrChoice
		}
		ps[i] = *p
	}
	if !disjoint(ps) {
		return ErrChoice
	}
	return nil
}

func (c *Config) slot(node state.FID) (int, bool) {
	return slices.BinarySearchFunc(c.Peers, node, func(p Peer, n state.FID) int { return cmp.Compare(p.Node, n) })
}

func (c *Config) route(s *state.State, t *access.Table, choice []Choice) error {
	net := network(s.Params().NetworkPrefix)
	ex := excluded(&net)
	for i := range choice {
		ch := &choice[i]
		kid, ok := s.KeyByID(ch.Gateway)
		if !ok || s.Key(kid).Role != state.RoleNode {
			continue
		}
		j, ok := c.slot(state.FID(s.Key(kid).Owner))
		if !ok {
			continue
		}
		for _, r := range t.Routes(c.Peers[j].Node) {
			if p, ok := access.Overlap(&ch.Prefix, &r); ok {
				c.Peers[j].Routes = without(p, ex, c.Peers[j].Routes)
			}
		}
	}
	var all []op.Prefix
	for j := range c.Peers {
		rs := c.Peers[j].Routes
		slices.SortFunc(rs, func(a, b op.Prefix) int { return comparePrefix(&a, &b) })
		kept := rs[:0]
		for _, p := range rs {
			if n := len(kept); n > 0 {
				if _, ok := access.Overlap(&kept[n-1], &p); ok {
					continue
				}
			}
			kept = append(kept, p)
		}
		c.Peers[j].Routes = slices.Clip(kept)
		all = append(all, kept...)
	}
	if !disjoint(all) {
		return ErrChoice
	}
	return nil
}

func (c *Config) Via(addr *[16]byte) (state.FID, int, bool) {
	if c.via == nil {
		return 0, 0, false
	}
	j, ok := c.via.Lookup(addr)
	if !ok || j == sentinel {
		return 0, 0, false
	}
	return c.Peers[j].Node, int(j), true
}

type ChoiceState uint8

const (
	ChoiceInForce ChoiceState = iota
	ChoiceNoNode
	ChoiceSelf
	choiceNotPeer
	ChoiceNoRoute
	ChoiceNoAllow
)

func (s ChoiceState) String() string {
	switch s {
	case ChoiceInForce:
		return "in force"
	case ChoiceNoNode:
		return "no such node"
	case ChoiceSelf:
		return "this node"
	case choiceNotPeer:
		return "not a peer"
	case ChoiceNoRoute:
		return "no Route in force"
	case ChoiceNoAllow:
		return "no Allow to the prefix"
	}
	return "unknown"
}

func (c *Config) Explain(s *state.State, t *access.Table, choice []Choice) []ChoiceState {
	out := make([]ChoiceState, len(choice))
	for i := range choice {
		ch := &choice[i]
		kid, ok := s.KeyByID(ch.Gateway)
		if !ok || s.Key(kid).Role != state.RoleNode {
			out[i] = ChoiceNoNode
			continue
		}
		gw := state.FID(s.Key(kid).Owner)
		if gw == c.Self {
			out[i] = ChoiceSelf
			continue
		}
		if _, ok := c.slot(gw); !ok {
			out[i] = choiceNotPeer
			continue
		}
		out[i] = ChoiceNoRoute
		for _, r := range t.Routes(gw) {
			if _, ok := access.Overlap(&ch.Prefix, &r); ok {
				out[i] = ChoiceNoAllow
				break
			}
		}
		if out[i] == ChoiceNoAllow && c.allowed(t, gw, &ch.Prefix) {
			out[i] = ChoiceInForce
		}
	}
	return out
}

func (c *Config) allowed(t *access.Table, gw state.FID, p *op.Prefix) bool {
	rules := t.Rules(gw)
	for i := range rules {
		r := &rules[i]
		if !t.Gateway(r) || !t.From(r, c.Self) {
			continue
		}
		for _, q := range t.Prefixes(r) {
			if _, ok := access.Overlap(p, &q); ok {
				return true
			}
		}
	}
	return false
}

func NetPrefix(p op.Prefix) netip.Prefix {
	if p.Size == 4 {
		return netip.PrefixFrom(netip.AddrFrom4([4]byte(p.Addr[:4])), int(p.Bits))
	}
	return netip.PrefixFrom(netip.AddrFrom16(p.Addr), int(p.Bits))
}
