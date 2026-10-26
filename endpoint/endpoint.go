package endpoint

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"slices"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const (
	wireVersion  = 1
	MaxAddrs     = 8
	addrSize     = 18
	recordDomain = "writ/endpoint\x00"
	queryDomain  = "writ/endpoint-query\x00"
)

var (
	ErrWire    = errors.New("endpoint: malformed message")
	ErrAddrs   = errors.New("endpoint: too many or invalid addresses")
	ErrTargets = errors.New("endpoint: the root key is not a target")
)

type Record struct {
	Node       op.PubKey
	Seq        uint64
	Height     uint64
	HeaderHash [32]byte
	addrs      [MaxAddrs]netip.AddrPort
	n          uint8
	Sig        sig.Signature
}

func (r *Record) Addrs() []netip.AddrPort { return r.addrs[:r.n] }

func (r *Record) SetAddrs(addrs []netip.AddrPort) error {
	if len(addrs) > MaxAddrs {
		return ErrAddrs
	}
	for i, a := range addrs {
		if !Valid(a) {
			return ErrAddrs
		}
		for _, b := range addrs[:i] {
			if a == b {
				return ErrAddrs
			}
		}
	}
	r.n = uint8(copy(r.addrs[:], addrs))
	return nil
}

func Valid(a netip.AddrPort) bool {
	ip := a.Addr()
	if !ip.IsValid() || ip.Is4In6() || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || a.Port() == 0 {
		return false
	}
	if ip.Is4() {
		b := ip.As4()
		return b[0] != 0 && b[0] < 240
	}
	return true
}

func (r *Record) appendBody(dst []byte) []byte {
	dst = codec.AppendUint(codec.AppendArray(dst, 6), wireVersion)
	dst = r.Node.Append(dst)
	dst = codec.AppendUint(dst, r.Seq)
	dst = codec.AppendUint(dst, r.Height)
	dst = codec.AppendBytes(dst, r.HeaderHash[:])
	dst = codec.AppendArray(dst, uint64(r.n))
	var b [addrSize]byte
	for _, a := range r.Addrs() {
		dst = codec.AppendBytes(dst, appendAddr(b[:0], a))
	}
	return dst
}

func appendAddr(dst []byte, a netip.AddrPort) []byte {
	ip := a.Addr().As16()
	return binary.BigEndian.AppendUint16(append(dst, ip[:]...), a.Port())
}

func (r *Record) AppendMessage(dst, chainID []byte) []byte {
	return r.appendBody(codec.AppendBytes(append(dst, recordDomain...), chainID))
}

func (r *Record) Append(dst []byte) []byte {
	return codec.AppendBytes(r.appendBody(codec.AppendArray(dst, 2)), r.Sig[:])
}

func (r *Record) Sign(k *sig.PrivateKey, chainID []byte, rand io.Reader) error {
	s, err := k.Sign(rand, r.AppendMessage(nil, chainID))
	if err != nil {
		return err
	}
	r.Sig = s
	return nil
}

func (r *Record) Verify(k *sig.PublicKey, chainID, buf []byte) bool {
	return k.Verify(r.AppendMessage(buf[:0], chainID), &r.Sig)
}

func (r *Record) decode(d *codec.Decoder) error {
	if d.ArrayOf(2) != nil || d.ArrayOf(6) != nil {
		return ErrWire
	}
	if v, err := d.Uint(); err != nil || v != wireVersion {
		return ErrWire
	}
	var err error
	if r.Node, err = op.DecodePubKey(d); err != nil {
		return ErrWire
	}
	if r.Seq, err = d.Uint(); err != nil {
		return ErrWire
	}
	if r.Height, err = d.Uint(); err != nil || r.Height == 0 {
		return ErrWire
	}
	if d.FixedBytes(r.HeaderHash[:]) != nil {
		return ErrWire
	}
	n, err := d.Array()
	if err != nil || n > MaxAddrs {
		return ErrWire
	}
	var b [addrSize]byte
	for i := range n {
		if d.FixedBytes(b[:]) != nil {
			return ErrWire
		}
		a := netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[:16])).Unmap(), binary.BigEndian.Uint16(b[16:]))
		if !Valid(a) || has(r.addrs[:i], a) {
			return ErrWire
		}
		r.addrs[i] = a
	}
	r.n = uint8(n)
	if d.FixedBytes(r.Sig[:]) != nil {
		return ErrWire
	}
	r.Node.Bytes = bytes.Clone(r.Node.Bytes)
	return nil
}

func has(addrs []netip.AddrPort, a netip.AddrPort) bool {
	for _, b := range addrs {
		if a == b {
			return true
		}
	}
	return false
}

func DecodeRecord(b []byte) (Record, error) {
	var r Record
	d := codec.NewDecoder(b)
	if err := r.decode(&d); err != nil {
		return Record{}, err
	}
	if d.Done() != nil {
		return Record{}, ErrWire
	}
	return r, nil
}

type Query struct {
	Node       op.PubKey
	Height     uint64
	HeaderHash [32]byte
	Targets    []op.KeyID
	Sig        sig.Signature
}

func (q *Query) appendBody(dst []byte) []byte {
	dst = codec.AppendUint(codec.AppendArray(dst, 5), wireVersion)
	dst = q.Node.Append(dst)
	dst = codec.AppendUint(dst, q.Height)
	dst = codec.AppendBytes(dst, q.HeaderHash[:])
	dst = codec.AppendArray(dst, uint64(len(q.Targets)))
	for i := range q.Targets {
		dst = codec.AppendBytes(dst, q.Targets[i][:])
	}
	return dst
}

func (q *Query) AppendMessage(dst, chainID []byte) []byte {
	return q.appendBody(codec.AppendBytes(append(dst, queryDomain...), chainID))
}

func (q *Query) Append(dst []byte) []byte {
	return codec.AppendBytes(q.appendBody(codec.AppendArray(dst, 2)), q.Sig[:])
}

func (q *Query) Sign(k *sig.PrivateKey, chainID []byte, rand io.Reader) error {
	slices.SortFunc(q.Targets, func(a, b op.KeyID) int { return bytes.Compare(a[:], b[:]) })
	q.Targets = slices.Compact(q.Targets)
	if len(q.Targets) > 0 && q.Targets[0].IsRoot() {
		return ErrTargets
	}
	s, err := k.Sign(rand, q.AppendMessage(nil, chainID))
	if err != nil {
		return err
	}
	q.Sig = s
	return nil
}

func (q *Query) Verify(k *sig.PublicKey, chainID, buf []byte) bool {
	return k.Verify(q.AppendMessage(buf[:0], chainID), &q.Sig)
}

func DecodeQuery(b []byte, maxTargets int) (Query, error) {
	var q Query
	d := codec.NewDecoder(b)
	if d.ArrayOf(2) != nil || d.ArrayOf(5) != nil {
		return Query{}, ErrWire
	}
	if v, err := d.Uint(); err != nil || v != wireVersion {
		return Query{}, ErrWire
	}
	var err error
	if q.Node, err = op.DecodePubKey(&d); err != nil {
		return Query{}, ErrWire
	}
	if q.Height, err = d.Uint(); err != nil || q.Height == 0 {
		return Query{}, ErrWire
	}
	if d.FixedBytes(q.HeaderHash[:]) != nil {
		return Query{}, ErrWire
	}
	n, err := d.Array()
	if err != nil || n > maxTargets {
		return Query{}, ErrWire
	}
	q.Targets = make([]op.KeyID, n)
	for i := range q.Targets {
		t := &q.Targets[i]
		if d.FixedBytes(t[:]) != nil || t.IsRoot() || i > 0 && bytes.Compare(q.Targets[i-1][:], t[:]) >= 0 {
			return Query{}, ErrWire
		}
	}
	if d.FixedBytes(q.Sig[:]) != nil || d.Done() != nil {
		return Query{}, ErrWire
	}
	q.Node.Bytes = bytes.Clone(q.Node.Bytes)
	return q, nil
}

func AppendAnswer(dst []byte, records []*Record) []byte {
	dst = codec.AppendArray(dst, uint64(len(records)))
	for _, r := range records {
		dst = r.Append(dst)
	}
	return dst
}

func DecodeAnswer(b []byte, maxRecords int) ([]Record, error) {
	d := codec.NewDecoder(b)
	n, err := d.Array()
	if err != nil || n > maxRecords {
		return nil, ErrWire
	}
	out := make([]Record, n)
	for i := range out {
		if err := out[i].decode(&d); err != nil {
			return nil, err
		}
	}
	if d.Done() != nil {
		return nil, ErrWire
	}
	return out, nil
}
