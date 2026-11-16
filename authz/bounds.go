package authz

import (
	"slices"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
)

func NetworkIPv4(a [4]byte) bool {
	return a[0] == 100 && a[1]&0xc0 == 64
}

func within(p, r *op.Prefix) bool {
	if p.Size != r.Size || p.Bits < r.Bits {
		return false
	}
	full, rest := int(r.Bits)/8, r.Bits%8
	if string(p.Addr[:full]) != string(r.Addr[:full]) {
		return false
	}
	return rest == 0 || (p.Addr[full]^r.Addr[full])&^(0xff>>rest) == 0
}

func ReservedRoute(ps op.Prefixes, network params.ULA) bool {
	own := op.Prefix{Size: 16, Bits: 48}
	copy(own.Addr[:], network[:])
	for c := ps.Cursor(); c.Next(); {
		p := c.Prefix()
		if within(&p, &own) {
			return true
		}
		reserved := op.Reserved()
		for i := range reserved {
			if within(&p, &reserved[i]) {
				return true
			}
		}
	}
	return false
}

func PublicAddress(a *op.Address, network params.ULA) bool {
	own := op.Prefix{Size: 16, Bits: 48}
	copy(own.Addr[:], network[:])
	reserved, unroutable := op.Reserved(), op.Unroutable()
	return !a.In(&own) && !inAny(a, reserved[:]) && !inAny(a, unroutable[:])
}

func RouteDNS(ps op.Prefixes, dns op.Addresses, network params.ULA) bool {
	for c := dns.Cursor(); c.Next(); {
		a := c.Address()
		if !PublicAddress(&a, network) {
			return false
		}
		inside := false
		for p := ps.Cursor(); p.Next() && !inside; {
			r := p.Prefix()
			inside = a.In(&r)
		}
		if !inside {
			return false
		}
	}
	return true
}

func inAny(a *op.Address, ps []op.Prefix) bool {
	for i := range ps {
		if a.In(&ps[i]) {
			return true
		}
	}
	return false
}

const UpgradeLead = 30 * params.Day

func Upgrade(c state.Control, t, version, at uint64) bool {
	return !c.Pending(t) && version == c.Version(t)+1 && at > t && at-t <= UpgradeLead
}

func RootThreshold(threshold uint8, keys int) bool {
	return int(threshold)*2 > keys
}

const AnchorTenure = 30 * params.Day

func AnchorChange1(cur []state.Anchor, remove *op.Validators, added int, t uint64) bool {
	n := len(cur)
	if n >= 4 && 3*(remove.Len()+added) >= n {
		return false
	}
	for _, a := range cur {
		if removed(remove, a.Validator) {
			continue
		}
		if a.Since == 0 || a.Since <= t && t-a.Since >= AnchorTenure {
			return true
		}
	}
	return false
}

func EndpointsDistinct(cur []state.Anchor, b *op.AnchorSet) bool {
	for i := range cur {
		e := &cur[i].Endpoint
		if e.Port == 0 || removed(&b.Remove, cur[i].Validator) {
			continue
		}
		for j := i + 1; j < len(cur); j++ {
			if o := &cur[j].Endpoint; o.Port != 0 && !removed(&b.Remove, cur[j].Validator) && clash(e, o) {
				return false
			}
		}
		for c := b.Add.Cursor(); c.Next(); {
			if a := c.Anchor(); a.HasEndpoint && clash(e, &a.Endpoint) {
				return false
			}
		}
	}
	for c := b.Add.Cursor(); c.Next(); {
		a := c.Anchor()
		if !a.HasEndpoint {
			continue
		}
		for o := c; o.Next(); {
			if n := o.Anchor(); n.HasEndpoint && clash(&a.Endpoint, &n.Endpoint) {
				return false
			}
		}
	}
	return true
}

func clash(a, b *op.Endpoint) bool {
	if a.NodeID == b.NodeID {
		return true
	}
	if a.Addr != b.Addr {
		return false
	}
	return a.Port == b.Port || a.Port == b.P2PPort || a.P2PPort == b.Port || a.P2PPort == b.P2PPort
}

func removed(remove *op.Validators, v op.ValidatorKey) bool {
	for c := remove.Cursor(); c.Next(); {
		if c.ValidatorKey() == v {
			return true
		}
	}
	return false
}

func AnchorChange(start, cur []state.Anchor, removed, added int) bool {
	return 3*(changed(start, cur)+removed+added) < len(start)
}

func changed(from, to []state.Anchor) int {
	n := 0
	for _, set := range [2][2][]state.Anchor{{from, to}, {to, from}} {
		for _, a := range set[0] {
			if !slices.ContainsFunc(set[1], func(b state.Anchor) bool { return b.Validator == a.Validator }) {
				n++
			}
		}
	}
	return n
}
