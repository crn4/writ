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

func (r *Rules) InviteTerms(b *op.Invite, t uint64) bool {
	p := r.s.Params()
	return b.Enrollments != 0 && b.Expiry > t && b.Expiry-t <= p.InviteMaxExpiry && b.NodeLifetime <= p.NodeLifetimeMax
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

func RootThreshold(threshold uint8, keys int) bool {
	return int(threshold)*2 > keys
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
