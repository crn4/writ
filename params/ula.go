package params

import (
	"errors"
	"io"
	"net/netip"
)

var ErrULA = errors.New("params: the network prefix is not a ULA /48")

var CarrierGrade = netip.MustParsePrefix("100.64.0.0/10")

type ULA [6]byte

func (u ULA) Valid() bool { return u[0] == 0xfd }

func RandomULA(r io.Reader) (ULA, error) {
	var u ULA
	if _, err := io.ReadFull(r, u[1:]); err != nil {
		return u, err
	}
	u[0] = 0xfd
	return u, nil
}

func (u ULA) Prefix() netip.Prefix {
	var a [16]byte
	copy(a[:], u[:])
	return netip.PrefixFrom(netip.AddrFrom16(a), 48)
}

func (u ULA) MarshalText() ([]byte, error) {
	if !u.Valid() {
		return nil, ErrULA
	}
	return []byte(u.Prefix().String()), nil
}

func (u *ULA) UnmarshalText(b []byte) error {
	p, err := netip.ParsePrefix(string(b))
	if err != nil || p.Bits() != 48 || !p.Addr().Is6() || p.Masked() != p {
		return ErrULA
	}
	a := p.Addr().As16()
	var v ULA
	copy(v[:], a[:6])
	if !v.Valid() {
		return ErrULA
	}
	*u = v
	return nil
}
