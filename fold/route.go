package fold

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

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

func reservedRoute(ps op.Prefixes, network params.ULA) bool {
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
