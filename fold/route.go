package fold

import (
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

var reservedPrefixes = [...]op.Prefix{
	{Addr: [16]byte{127}, Size: 4, Bits: 8},
	{Addr: [16]byte{224}, Size: 4, Bits: 4},
	{Addr: [16]byte{169, 254}, Size: 4, Bits: 16},
	{Addr: [16]byte{100, 64}, Size: 4, Bits: 10},
	{Addr: [16]byte{15: 1}, Size: 16, Bits: 128},
	{Addr: [16]byte{0xff}, Size: 16, Bits: 8},
	{Addr: [16]byte{0xfe, 0x80}, Size: 16, Bits: 10},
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

func reservedRoute(ps op.Prefixes, network params.ULA) bool {
	own := op.Prefix{Size: 16, Bits: 48}
	copy(own.Addr[:], network[:])
	for c := ps.Cursor(); c.Next(); {
		p := c.Prefix()
		if within(&p, &own) {
			return true
		}
		for i := range reservedPrefixes {
			if within(&p, &reservedPrefixes[i]) {
				return true
			}
		}
	}
	return false
}
