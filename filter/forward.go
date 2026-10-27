package filter

import (
	"errors"
	"net/netip"

	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/prefix"
)

var ErrPrefix = errors.New("filter: invalid prefix for forwarding")

var unroutable = [...]op.Prefix{
	{Addr: [16]byte{0}, Size: 4, Bits: 8},
	{Addr: [16]byte{240}, Size: 4, Bits: 4},
	{Size: 16, Bits: 128},
}

func host(a netip.Addr) op.Prefix {
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		var p op.Prefix
		copy(p.Addr[:], b[:])
		p.Size, p.Bits = 4, 32
		return p
	}
	return op.Prefix{Addr: a.As16(), Size: 16, Bits: 128}
}

func ends(c op.Prefix) (op.Prefix, op.Prefix, bool) {
	if c.Size != 4 || c.Bits >= 31 {
		return op.Prefix{}, op.Prefix{}, false
	}
	network, bcast := c, c
	for i := int(c.Bits); i < 32; i++ {
		network.Addr[i/8] &^= 0x80 >> (i % 8)
		bcast.Addr[i/8] |= 0x80 >> (i % 8)
	}
	network.Bits, bcast.Bits = 32, 32
	return network, bcast, true
}

func NewForward(network params.ULA, locals []netip.Addr, connected, routes []op.Prefix) (*Forward, error) {
	fw := &Forward{blocked: prefix.New(), connected: prefix.New(), routes: prefix.New()}
	own := op.Prefix{Size: 16, Bits: 48}
	copy(own.Addr[:], network[:])
	fw.blocked.Insert(own, 48)
	for _, p := range op.Reserved() {
		fw.blocked.Insert(p, int32(p.Bits))
	}
	for _, p := range unroutable {
		fw.blocked.Insert(p, int32(p.Bits))
	}
	for _, a := range locals {
		if !a.IsValid() {
			return nil, ErrPrefix
		}
		p := host(a)
		fw.blocked.Insert(p, int32(p.Bits))
	}
	for _, c := range connected {
		if !fw.connected.Insert(c, int32(c.Bits)) {
			return nil, ErrPrefix
		}
		if n, b, ok := ends(c); ok {
			fw.blocked.Insert(n, 32)
			fw.blocked.Insert(b, 32)
		}
	}
	for _, r := range routes {
		if !fw.routes.Insert(r, int32(r.Bits)) {
			return nil, ErrPrefix
		}
	}
	return fw, nil
}
