package op

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

var ErrEndpoint = errors.New("op: want an anchor endpoint IP:PORT/P2P-PORT/NODE-ID-HEX")

func ParseEndpoint(s string) (Endpoint, error) {
	at, rest, ok := strings.Cut(s, "/")
	p2p, node, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 {
		return Endpoint{}, ErrEndpoint
	}
	ap, err := netip.ParseAddrPort(at)
	if err != nil || ap.Addr().Zone() != "" || ap.Addr().Is4In6() {
		return Endpoint{}, ErrEndpoint
	}
	port, err := strconv.ParseUint(p2p, 10, 16)
	if err != nil {
		return Endpoint{}, ErrEndpoint
	}
	e := Endpoint{Addr: AddressOf(ap.Addr()), Port: ap.Port(), P2PPort: uint16(port)}
	if len(node) != 2*len(e.NodeID) {
		return Endpoint{}, ErrEndpoint
	}
	if _, err := hex.Decode(e.NodeID[:], []byte(node)); err != nil || !e.Valid() {
		return Endpoint{}, ErrEndpoint
	}
	return e, nil
}

func AddressOf(a netip.Addr) Address {
	if a.Is4() {
		var out Address
		b := a.As4()
		out.Size = 4
		copy(out.Addr[:], b[:])
		return out
	}
	return Address{Addr: a.As16(), Size: 16}
}

func (a Address) Netip() netip.Addr {
	if a.Size == 4 {
		return netip.AddrFrom4([4]byte(a.Addr[:4]))
	}
	return netip.AddrFrom16(a.Addr)
}

func (e *Endpoint) Valid() bool {
	return (e.Addr.Size == 4 && [12]byte(e.Addr.Addr[4:]) == [12]byte{} || e.Addr.Size == 16 && [12]byte(e.Addr.Addr[:12]) != v4InV6) &&
		e.Port != 0 && e.P2PPort != 0 && e.Port != e.P2PPort && e.NodeID != [20]byte{}
}

func (e *Endpoint) Clashes(o *Endpoint) bool {
	return e.NodeID == o.NodeID || e.Addr == o.Addr
}

func (e *Endpoint) String() string {
	return netip.AddrPortFrom(e.Addr.Netip(), e.Port).String() + "/" + strconv.Itoa(int(e.P2PPort)) + "/" + hex.EncodeToString(e.NodeID[:])
}
