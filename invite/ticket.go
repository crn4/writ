package invite

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/crn4/writ/bundle"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
)

const (
	version     = 1
	prefix      = "writ1:"
	maxURL      = 128
	maxTicket   = 400
	commitSize  = 16
	mailboxSize = 32
)

var (
	ErrTicket = errors.New("invite: not a writ invitation")
	ErrURL    = errors.New("invite: the anchor address is not an https URL with a port")
	ErrExpiry = errors.New("invite: the expiry must be in the future and at most 5 minutes away")
)

var mailboxDomain = []byte("writ/invite-mailbox\x00")

type Ticket struct {
	ChainID []byte
	URL     string
	Anchor  op.PubKey
	Host    [32]byte
	Commit  [commitSize]byte
	Expires uint64
}

type Mailbox [mailboxSize]byte

func (t Ticket) append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 7)
	dst = codec.AppendUint(dst, version)
	dst = codec.AppendBytes(dst, t.ChainID)
	dst = codec.AppendBytes(dst, []byte(t.URL))
	dst = t.Anchor.Append(dst)
	dst = codec.AppendBytes(dst, t.Host[:])
	dst = codec.AppendBytes(dst, t.Commit[:])
	return codec.AppendUint(dst, t.Expires)
}

func (t Ticket) String() string {
	return prefix + base64.RawURLEncoding.EncodeToString(t.append(nil))
}

func (t Ticket) Mailbox() Mailbox {
	h := sha256.New()
	h.Write(mailboxDomain)
	h.Write(t.Host[:])
	var m Mailbox
	h.Sum(m[:0])
	return m
}

func (t Ticket) hash() [32]byte {
	return sha256.Sum256(t.append(nil))
}

func ParseTicket(s string) (Ticket, error) {
	s = strings.TrimSpace(s)
	if len(s) > maxTicket || !strings.HasPrefix(s, prefix) {
		return Ticket{}, ErrTicket
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s[len(prefix):])
	if err != nil {
		return Ticket{}, ErrTicket
	}
	return decodeTicket(raw)
}

func decodeTicket(raw []byte) (Ticket, error) {
	var t Ticket
	d := codec.NewDecoder(raw)
	if d.ArrayOf(7) != nil {
		return t, ErrTicket
	}
	if v, err := d.Uint(); err != nil || v != version {
		return t, ErrTicket
	}
	var err error
	if t.ChainID, err = d.Bytes(); err != nil || !validChainID(t.ChainID) {
		return t, ErrTicket
	}
	u, err := d.Bytes()
	if err != nil {
		return t, ErrTicket
	}
	t.URL = string(u)
	if !validURL(t.URL) {
		return t, ErrURL
	}
	if t.Anchor, err = op.DecodePubKey(&d); err != nil {
		return t, ErrTicket
	}
	if d.FixedBytes(t.Host[:]) != nil || d.FixedBytes(t.Commit[:]) != nil {
		return t, ErrTicket
	}
	if t.Expires, err = d.Uint(); err != nil || d.Done() != nil {
		return t, ErrTicket
	}
	return t, nil
}

func validChainID(b []byte) bool {
	return len(b) > 0 && len(b) <= op.MaxChainID
}

func validURL(s string) bool {
	if len(s) == 0 || len(s) > maxURL || strings.HasSuffix(s, "/") {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return bundle.ValidURL(s)
}
