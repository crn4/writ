package regen

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

const (
	recordVersion = 1
	domain        = "writ/regenesis\x00"
)

var (
	ErrRecord    = errors.New("regen: malformed record")
	ErrNumber    = errors.New("regen: the Regenesis number is not the next one")
	ErrAppHash   = errors.New("regen: the AppHash after H differs")
	ErrChainID   = errors.New("regen: the new chain id is empty, too long or unchanged")
	ErrTime      = errors.New("regen: the genesis time is before the time of H")
	ErrAnchors   = errors.New("regen: invalid anchor set")
	ErrSignature = errors.New("regen: not enough valid root signatures")
)

type Record struct {
	Number      uint64
	ChainID     []byte
	AppVersion  uint64
	Anchors     op.Anchors
	Height      uint64
	HeaderHash  [sha256.Size]byte
	AppHash     [sha256.Size]byte
	GenesisTime uint64
	RootSigs    []RootSig
}

type RootSig struct {
	Index uint8
	Sig   sig.Signature
}

func (r *Record) appendBody(dst []byte) []byte {
	dst = codec.AppendArray(dst, 9)
	dst = codec.AppendUint(dst, recordVersion)
	dst = codec.AppendUint(dst, r.Number)
	dst = codec.AppendBytes(dst, r.ChainID)
	dst = codec.AppendUint(dst, r.AppVersion)
	dst = append(dst, r.Anchors.Bytes()...)
	dst = codec.AppendUint(dst, r.Height)
	dst = codec.AppendBytes(dst, r.HeaderHash[:])
	dst = codec.AppendBytes(dst, r.AppHash[:])
	return codec.AppendUint(dst, r.GenesisTime)
}

func (r *Record) Message() []byte {
	return r.appendBody(append([]byte(nil), domain...))
}

func (r *Record) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 2)
	dst = r.appendBody(dst)
	dst = codec.AppendArray(dst, uint64(len(r.RootSigs)))
	for _, s := range r.RootSigs {
		dst = codec.AppendBytes(codec.AppendUint(codec.AppendArray(dst, 2), uint64(s.Index)), s.Sig[:])
	}
	return dst
}

func Decode(b []byte, lim *op.Limits) (*Record, error) {
	d := codec.NewDecoder(b)
	r := &Record{}
	if d.ArrayOf(2) != nil || d.ArrayOf(9) != nil {
		return nil, ErrRecord
	}
	v, err := d.Uint()
	if err != nil || v != recordVersion {
		return nil, ErrRecord
	}
	if r.Number, err = d.Uint(); err != nil {
		return nil, ErrRecord
	}
	if r.ChainID, err = d.Bytes(); err != nil {
		return nil, ErrRecord
	}
	if r.AppVersion, err = d.Uint(); err != nil {
		return nil, ErrRecord
	}
	if r.Anchors, err = op.DecodeAnchors(&d, lim); err != nil {
		return nil, ErrRecord
	}
	if r.Height, err = d.Uint(); err != nil {
		return nil, ErrRecord
	}
	if d.FixedBytes(r.HeaderHash[:]) != nil || d.FixedBytes(r.AppHash[:]) != nil {
		return nil, ErrRecord
	}
	if r.GenesisTime, err = d.Uint(); err != nil {
		return nil, ErrRecord
	}
	n, err := d.Array()
	if err != nil || n > op.MaxSignatures {
		return nil, ErrRecord
	}
	for range n {
		var s RootSig
		if d.ArrayOf(2) != nil {
			return nil, ErrRecord
		}
		i, err := d.Uint()
		if err != nil || i > 255 || d.FixedBytes(s.Sig[:]) != nil {
			return nil, ErrRecord
		}
		if len(r.RootSigs) > 0 && uint8(i) <= r.RootSigs[len(r.RootSigs)-1].Index {
			return nil, ErrRecord
		}
		s.Index = uint8(i)
		r.RootSigs = append(r.RootSigs, s)
	}
	if d.Done() != nil {
		return nil, ErrRecord
	}
	return r, nil
}

func (r *Record) Sign(k *sig.PrivateKey, index uint8, rand interface{ Read([]byte) (int, error) }) error {
	s, err := k.Sign(rand, r.Message())
	if err != nil {
		return err
	}
	for i, o := range r.RootSigs {
		if o.Index == index {
			r.RootSigs[i].Sig = s
			return nil
		}
		if o.Index > index {
			r.RootSigs = append(r.RootSigs[:i], append([]RootSig{{index, s}}, r.RootSigs[i:]...)...)
			return nil
		}
	}
	r.RootSigs = append(r.RootSigs, RootSig{index, s})
	return nil
}

func (r *Record) Verify(s *state.State, timeH uint64) error {
	c := s.Control()
	if r.Number != c.Regenesis+1 {
		return ErrNumber
	}
	if r.AppHash != s.AppHash() {
		return ErrAppHash
	}
	if len(r.ChainID) == 0 || len(r.ChainID) > op.MaxChainID || string(r.ChainID) == string(c.ChainID) {
		return ErrChainID
	}
	if r.GenesisTime < timeH {
		return ErrTime
	}
	if err := r.anchorsValid(s); err != nil {
		return err
	}
	return r.VerifyRoot(s)
}

func (r *Record) VerifyRoot(s *state.State) error {
	roots, threshold := s.Root()
	msg := r.Message()
	valid := 0
	for _, rs := range r.RootSigs {
		if int(rs.Index) >= len(roots) {
			continue
		}
		k := s.Key(roots[rs.Index])
		pub, err := sig.ParsePublicKey(k.Alg, k.Raw())
		if err != nil {
			continue
		}
		if pub.Verify(msg, &rs.Sig) {
			valid++
		}
	}
	if valid < int(threshold) {
		return ErrSignature
	}
	return nil
}

func (r *Record) anchorsValid(s *state.State) error {
	if r.Anchors.Len() == 0 {
		return ErrAnchors
	}
	current := s.Control().Anchors
	var keys []op.KeyID
	var validators []op.ValidatorKey
	for c := r.Anchors.Cursor(); c.Next(); {
		a := c.Anchor()
		id := a.Freshness.ID()
		for _, k := range keys {
			if k == id {
				return ErrAnchors
			}
		}
		for _, v := range validators {
			if v == a.Validator {
				return ErrAnchors
			}
		}
		keys, validators = append(keys, id), append(validators, a.Validator)
		kid, known := s.KeyByID(id)
		if !known {
			continue
		}
		same := false
		for _, o := range current {
			same = same || (o.Freshness == kid && o.Validator == a.Validator)
		}
		if !same {
			return ErrAnchors
		}
	}
	return nil
}

func (r *Record) Apply(s *state.State) [sha256.Size]byte {
	var anchors []op.Anchor
	for c := r.Anchors.Cursor(); c.Next(); {
		anchors = append(anchors, c.Anchor())
	}
	s.Regenesis(r.ChainID, r.AppVersion, anchors)
	return s.Commit()
}

const exportVersion = 1

var ErrExport = errors.New("regen: malformed export")

type Export struct {
	HeaderHash [32]byte
	File       snapshot.File
}

func (e *Export) Append(dst []byte) []byte {
	dst = codec.AppendUint(codec.AppendArray(dst, 3), exportVersion)
	dst = codec.AppendBytes(dst, e.HeaderHash[:])
	return codec.AppendBytes(dst, e.File.Append(nil))
}

func DecodeExport(b []byte) (*Export, error) {
	d := codec.NewDecoder(b)
	e := &Export{}
	if d.ArrayOf(3) != nil {
		return nil, ErrExport
	}
	if v, err := d.Uint(); err != nil || v != exportVersion {
		return nil, ErrExport
	}
	if d.FixedBytes(e.HeaderHash[:]) != nil {
		return nil, ErrExport
	}
	raw, err := d.Bytes()
	if err != nil || d.Done() != nil {
		return nil, ErrExport
	}
	if e.File, err = snapshot.DecodeFile(raw); err != nil {
		return nil, err
	}
	return e, nil
}

var ErrGenesis = errors.New("regen: the genesis state does not match its record")

type Genesis struct {
	Record []byte `json:"regenesis"`
	State  []byte `json:"state"`
}

func ParseGenesis(b []byte) (*Genesis, bool) {
	var rs Genesis
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&rs) != nil || len(rs.Record) == 0 || len(rs.State) == 0 {
		return nil, false
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, false
	}
	return &rs, true
}

func (rs *Genesis) Open() (*Record, *state.State, uint64, error) {
	f, err := snapshot.DecodeFile(rs.State)
	if err != nil {
		return nil, nil, 0, err
	}
	s, err := f.State()
	if err != nil {
		return nil, nil, 0, err
	}
	lim := s.Params().Limits
	r, err := Decode(rs.Record, &lim)
	if err != nil {
		return nil, nil, 0, err
	}
	if f.AppHash != r.AppHash || f.Height != r.Height {
		return nil, nil, 0, ErrGenesis
	}
	if err := r.Verify(s, f.Time); err != nil {
		return nil, nil, 0, err
	}
	r.Apply(s)
	return r, s, f.Time, nil
}
