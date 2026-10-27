package probe

import (
	"encoding/binary"
	"net/netip"
)

const (
	Size      = 64
	NonceSize = 16
)

var (
	requestMagic = [4]byte{'W', 'P', 'R', 'Q'}
	answerMagic  = [4]byte{'W', 'P', 'R', 'S'}
)

type Nonce [NonceSize]byte

func AppendRequest(dst []byte, n *Nonce) []byte {
	dst = append(dst, requestMagic[:]...)
	dst = append(dst, n[:]...)
	return append(dst, make([]byte, Size-4-NonceSize)...)
}

func ParseRequest(b []byte) (Nonce, bool) {
	if len(b) != Size || [4]byte(b[:4]) != requestMagic || !zero(b[4+NonceSize:]) {
		return Nonce{}, false
	}
	return Nonce(b[4 : 4+NonceSize]), true
}

func AppendAnswer(dst []byte, n *Nonce, from netip.AddrPort) []byte {
	dst = append(dst, answerMagic[:]...)
	dst = append(dst, n[:]...)
	a := from.Addr().As16()
	dst = append(dst, a[:]...)
	dst = binary.BigEndian.AppendUint16(dst, from.Port())
	return append(dst, make([]byte, Size-4-NonceSize-18)...)
}

func IsAnswer(b []byte) bool {
	return len(b) == Size && [4]byte(b[:4]) == answerMagic
}

func ParseAnswer(b []byte) (Nonce, netip.AddrPort, bool) {
	const end = 4 + NonceSize + 18
	if !IsAnswer(b) || !zero(b[end:]) {
		return Nonce{}, netip.AddrPort{}, false
	}
	ip := netip.AddrFrom16([16]byte(b[4+NonceSize : 4+NonceSize+16])).Unmap()
	return Nonce(b[4 : 4+NonceSize]), netip.AddrPortFrom(ip, binary.BigEndian.Uint16(b[end-2:end])), true
}

func zero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
