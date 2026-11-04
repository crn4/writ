package endpoint

import (
	"bytes"
	"io"
	"slices"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
)

const memberQueryDomain = "writ/member-query\x00"

type MemberQuery struct {
	Delegation delegation.Delegation
	Seq        uint64
	Height     uint64
	HeaderHash [32]byte
	Targets    []op.KeyID
	Sig        sig.Signature
}

func (q *MemberQuery) appendBody(dst []byte) []byte {
	var buf [delegation.MaxSize]byte
	dst = codec.AppendUint(codec.AppendArray(dst, 6), wireVersion)
	dst = codec.AppendBytes(dst, q.Delegation.Append(buf[:0]))
	dst = codec.AppendUint(dst, q.Seq)
	dst = codec.AppendUint(dst, q.Height)
	dst = codec.AppendBytes(dst, q.HeaderHash[:])
	return appendTargets(dst, q.Targets)
}

func appendTargets(dst []byte, targets []op.KeyID) []byte {
	dst = codec.AppendArray(dst, uint64(len(targets)))
	for i := range targets {
		dst = codec.AppendBytes(dst, targets[i][:])
	}
	return dst
}

func (q *MemberQuery) AppendMessage(dst, chainID []byte) []byte {
	return q.appendBody(codec.AppendBytes(append(dst, memberQueryDomain...), chainID))
}

func (q *MemberQuery) Append(dst []byte) []byte {
	return codec.AppendBytes(q.appendBody(codec.AppendArray(dst, 2)), q.Sig[:])
}

func (q *MemberQuery) Sign(k *sig.PrivateKey, chainID []byte, rand io.Reader) error {
	slices.SortFunc(q.Targets, func(a, b op.KeyID) int { return bytes.Compare(a[:], b[:]) })
	q.Targets = slices.Compact(q.Targets)
	if len(q.Targets) > 0 && q.Targets[0].IsRoot() {
		return ErrTargets
	}
	pub := k.Public()
	if k.Alg() != q.Delegation.Member.Alg || !bytes.Equal(pub.AppendBytes(nil), q.Delegation.Member.Bytes) {
		return delegation.ErrKey
	}
	s, err := k.Sign(rand, q.AppendMessage(nil, chainID))
	if err != nil {
		return err
	}
	q.Sig = s
	return nil
}

func (q *MemberQuery) Verify(k *sig.PublicKey, chainID, buf []byte) bool {
	return k.Verify(q.AppendMessage(buf[:0], chainID), &q.Sig)
}

func MaxMemberQuery(maxTargets int) int {
	return 9 + delegation.MaxSize + 9 + 9 + 9 + 34 + 9 + maxTargets*(op.KeyIDSize+2) + 2 + sig.SignatureSize
}

func DecodeMemberQuery(b []byte, maxTargets int) (MemberQuery, error) {
	var q MemberQuery
	d := codec.NewDecoder(b)
	if d.ArrayOf(2) != nil || d.ArrayOf(6) != nil {
		return MemberQuery{}, ErrWire
	}
	if v, err := d.Uint(); err != nil || v != wireVersion {
		return MemberQuery{}, ErrWire
	}
	raw, err := d.Bytes()
	if err != nil || q.Delegation.Decode(raw) != nil {
		return MemberQuery{}, ErrWire
	}
	if q.Seq, err = d.Uint(); err != nil {
		return MemberQuery{}, ErrWire
	}
	if q.Height, err = d.Uint(); err != nil || q.Height == 0 {
		return MemberQuery{}, ErrWire
	}
	if d.FixedBytes(q.HeaderHash[:]) != nil {
		return MemberQuery{}, ErrWire
	}
	if q.Targets, err = decodeTargets(&d, maxTargets); err != nil {
		return MemberQuery{}, err
	}
	if d.FixedBytes(q.Sig[:]) != nil || d.Done() != nil {
		return MemberQuery{}, ErrWire
	}
	return q, nil
}

func decodeTargets(d *codec.Decoder, maxTargets int) ([]op.KeyID, error) {
	n, err := d.Array()
	if err != nil || n > maxTargets {
		return nil, ErrWire
	}
	out := make([]op.KeyID, n)
	for i := range out {
		t := &out[i]
		if d.FixedBytes(t[:]) != nil || t.IsRoot() || i > 0 && bytes.Compare(out[i-1][:], t[:]) >= 0 {
			return nil, ErrWire
		}
	}
	return out, nil
}
