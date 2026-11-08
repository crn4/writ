package invite

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	nonceSize  = 32
	CodeDigits = 6
	codeSpace  = 1000000
)

var (
	ErrClosed  = errors.New("invite: the invitation is closed")
	ErrOrder   = errors.New("invite: message out of order")
	ErrMessage = errors.New("invite: malformed or forged message")
	ErrCode    = errors.New("invite: the code does not match; the invitation is closed")
	ErrExpired = errors.New("invite: the invitation has expired")
)

var (
	sessionDomain = []byte("writ/invite\x00")
	commitDomain  = []byte("writ/invite-commit\x00")
	labelRequest  = "request"
	labelOffer    = "offer"
	labelSign     = "signature"
	labelNotice   = "notice"
	labelCode     = "code"
	labelConfirm  = "confirm"
)

type session struct {
	prk []byte
}

func commit(host *[32]byte, nonce *[nonceSize]byte) [commitSize]byte {
	h := sha256.New()
	h.Write(commitDomain)
	h.Write(host[:])
	h.Write(nonce[:])
	var out [commitSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

func newSession(priv *ecdh.PrivateKey, peer []byte, ticket [32]byte, host, guest []byte) (*session, error) {
	pub, err := ecdh.X25519().NewPublicKey(peer)
	if err != nil {
		return nil, ErrMessage
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, ErrMessage
	}
	salt := make([]byte, 0, len(sessionDomain)+32+len(host)+len(guest))
	salt = append(append(append(append(salt, sessionDomain...), ticket[:]...), host...), guest...)
	prk, err := hkdf.Extract(sha256.New, shared, salt)
	clear(shared)
	if err != nil {
		return nil, err
	}
	return &session{prk: prk}, nil
}

func (s *session) key(label string) []byte {
	k, err := hkdf.Expand(sha256.New, s.prk, label, chacha20poly1305.KeySize)
	if err != nil {
		panic(err)
	}
	return k
}

func (s *session) seal(label string, plain []byte) []byte {
	k := s.key(label)
	defer clear(k)
	a, _ := chacha20poly1305.New(k)
	var nonce [chacha20poly1305.NonceSize]byte
	return a.Seal(nil, nonce[:], plain, []byte(label))
}

func (s *session) open(label string, box []byte) ([]byte, error) {
	k := s.key(label)
	defer clear(k)
	a, _ := chacha20poly1305.New(k)
	var nonce [chacha20poly1305.NonceSize]byte
	plain, err := a.Open(nil, nonce[:], box, []byte(label))
	if err != nil {
		return nil, ErrMessage
	}
	return plain, nil
}

func (s *session) code(label string, parts ...[]byte) string {
	var info []byte
	info = append(info, label...)
	for _, p := range parts {
		h := sha256.Sum256(p)
		info = append(info, h[:]...)
	}
	b, err := hkdf.Expand(sha256.New, s.prk, string(info), 8)
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%0*d", CodeDigits, binary.BigEndian.Uint64(b)%codeSpace)
}

func (s *session) close() {
	clear(s.prk)
}

func sameCode(a, b string) bool {
	if len(a) != CodeDigits || len(b) != CodeDigits {
		return false
	}
	var d byte
	for i := range CodeDigits {
		d |= a[i] ^ b[i]
	}
	return d == 0
}
