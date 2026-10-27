package netcfg

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

var ErrPrefix = errors.New("netcfg: invalid address or prefix")

const (
	darwinAFInet  = 2
	darwinAFInet6 = 30
	darwinAFLink  = 18
	rtmVersion    = 5
	rtmAdd        = 1
	rtfUp         = 0x1
	rtfStatic     = 0x800
	rtaDst        = 0x1
	rtaGateway    = 0x2
	rtaNetmask    = 0x4
	rtMsghdrSize  = 92
	ifNameSize    = 16
	in6Infinite   = 0xffffffff
	in6IffNodad   = 0x20
)

func mask(bits, size int) []byte {
	m := make([]byte, size)
	for i := range m {
		switch {
		case bits >= 8:
			m[i] = 0xff
			bits -= 8
		case bits > 0:
			m[i] = byte(0xff << (8 - bits))
			bits = 0
		}
	}
	return m
}

func name(dst []byte, ifname string) error {
	if len(ifname) == 0 || len(ifname) >= ifNameSize {
		return ErrPrefix
	}
	copy(dst, ifname)
	return nil
}

func linuxIn6Ifreq(p netip.Prefix, index int32) ([24]byte, error) {
	var b [24]byte
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() {
		return b, ErrPrefix
	}
	a := p.Addr().As16()
	copy(b[:16], a[:])
	binary.NativeEndian.PutUint32(b[16:], uint32(p.Bits()))
	binary.NativeEndian.PutUint32(b[20:], uint32(index))
	return b, nil
}

func sockaddrIn6(dst []byte, a []byte) {
	dst[0], dst[1] = 28, darwinAFInet6
	copy(dst[8:24], a)
}

func sockaddrIn(dst []byte, a []byte) {
	dst[0], dst[1] = 16, darwinAFInet
	copy(dst[4:8], a)
}

func darwinIn6AliasReq(ifname string, p netip.Prefix) ([128]byte, error) {
	var b [128]byte
	if !p.IsValid() || !p.Addr().Is6() || p.Addr().Is4In6() {
		return b, ErrPrefix
	}
	if err := name(b[:ifNameSize], ifname); err != nil {
		return b, err
	}
	a := p.Addr().As16()
	sockaddrIn6(b[16:44], a[:])
	sockaddrIn6(b[72:100], mask(p.Bits(), 16))
	binary.NativeEndian.PutUint32(b[100:], in6IffNodad)
	binary.NativeEndian.PutUint32(b[120:], in6Infinite)
	binary.NativeEndian.PutUint32(b[124:], in6Infinite)
	return b, nil
}

func darwinIfAliasReq(ifname string, p netip.Prefix) ([64]byte, error) {
	var b [64]byte
	if !p.IsValid() || !p.Addr().Is4() {
		return b, ErrPrefix
	}
	if err := name(b[:ifNameSize], ifname); err != nil {
		return b, err
	}
	a := p.Addr().As4()
	sockaddrIn(b[16:32], a[:])
	sockaddrIn(b[32:48], a[:])
	sockaddrIn(b[48:64], mask(p.Bits(), 4))
	return b, nil
}

func darwinRouteAdd(seq int32, index uint16, p netip.Prefix) ([]byte, error) {
	if !p.IsValid() || p.Addr().Is4In6() {
		return nil, ErrPrefix
	}
	p = p.Masked()
	size := 16
	if p.Addr().Is6() {
		size = 28
	}
	b := make([]byte, rtMsghdrSize+size+20+size)
	binary.NativeEndian.PutUint16(b[0:], uint16(len(b)))
	b[2], b[3] = rtmVersion, rtmAdd
	binary.NativeEndian.PutUint16(b[4:], index)
	binary.NativeEndian.PutUint32(b[8:], rtfUp|rtfStatic)
	binary.NativeEndian.PutUint32(b[12:], rtaDst|rtaGateway|rtaNetmask)
	binary.NativeEndian.PutUint32(b[20:], uint32(seq))
	dst, gw, nm := b[rtMsghdrSize:rtMsghdrSize+size], b[rtMsghdrSize+size:rtMsghdrSize+size+20], b[rtMsghdrSize+size+20:]
	if p.Addr().Is6() {
		a := p.Addr().As16()
		sockaddrIn6(dst, a[:])
		sockaddrIn6(nm, mask(p.Bits(), 16))
	} else {
		a := p.Addr().As4()
		sockaddrIn(dst, a[:])
		sockaddrIn(nm, mask(p.Bits(), 4))
	}
	gw[0], gw[1] = 20, darwinAFLink
	binary.NativeEndian.PutUint16(gw[2:], index)
	return b, nil
}
