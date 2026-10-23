package sig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
)

const p256CoordSize = 32

var p256HalfOrder = [p256CoordSize]byte{
	0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00,
	0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42,
	0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
}

const (
	derSequence = 0x30
	derInteger  = 0x02
	maxDERSize  = 2 + 2*(2+1+p256CoordSize)
)

func verifyP256(pub *ecdsa.PublicKey, msg []byte, s *Signature) bool {
	r, sv := s[:p256CoordSize], s[p256CoordSize:]
	if bytes.Compare(sv, p256HalfOrder[:]) > 0 {
		return false
	}
	digest := sha256.Sum256(msg)
	var der [maxDERSize]byte
	return ecdsa.VerifyASN1(pub, digest[:], appendDERSignature(der[:0], r, sv))
}

func appendDERSignature(dst, r, s []byte) []byte {
	r, s = trimInteger(r), trimInteger(s)
	body := derIntegerSize(r) + derIntegerSize(s)
	dst = append(dst, derSequence, byte(body))
	return appendDERInteger(appendDERInteger(dst, r), s)
}

func trimInteger(b []byte) []byte {
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

func derIntegerSize(b []byte) int {
	return 2 + len(b) + int(b[0]>>7)
}

func appendDERInteger(dst, b []byte) []byte {
	pad := int(b[0] >> 7)
	dst = append(dst, derInteger, byte(len(b)+pad))
	if pad == 1 {
		dst = append(dst, 0)
	}
	return append(dst, b...)
}
