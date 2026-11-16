package regen

import (
	"crypto/sha256"
	"errors"
	"slices"

	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/sig"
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
	ErrVersion   = errors.New("regen: the app version is not the rules version at H")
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
	err := r.Check(c.Regenesis, c.ChainID, timeH)
	if errors.Is(err, ErrNumber) {
		return err
	}
	if r.AppHash != s.AppHash() {
		return ErrAppHash
	}
	if err != nil {
		return err
	}
	if r.AppVersion != c.Version(timeH) {
		return ErrVersion
	}
	if err := r.anchorsValid(s); err != nil {
		return err
	}
	return r.VerifyRoot(s)
}

func (r *Record) Check(prevNumber uint64, prevChainID []byte, timeH uint64) error {
	if r.Number != prevNumber+1 {
		return ErrNumber
	}
	if len(r.ChainID) == 0 || len(r.ChainID) > op.MaxChainID || string(r.ChainID) == string(prevChainID) {
		return ErrChainID
	}
	if r.GenesisTime < timeH {
		return ErrTime
	}
	return nil
}

func (r *Record) VerifyRoot(s *state.State) error {
	roots, threshold := s.Root()
	return r.verifyRoot(len(roots), threshold, func(i int) (sig.Alg, []byte) {
		k := s.Key(roots[i])
		return k.Alg, k.Raw()
	})
}

func (r *Record) VerifyRootKeys(keys []op.PubKey, threshold uint8) error {
	if threshold == 0 {
		return ErrSignature
	}
	return r.verifyRoot(len(keys), threshold, func(i int) (sig.Alg, []byte) {
		return keys[i].Alg, keys[i].Bytes
	})
}

func (r *Record) verifyRoot(n int, threshold uint8, key func(int) (sig.Alg, []byte)) error {
	msg := r.Message()
	var counted [256]uint8
	valid := 0
	for _, rs := range r.RootSigs {
		if int(rs.Index) >= n || seen(counted[:valid], rs.Index, key) {
			continue
		}
		alg, raw := key(int(rs.Index))
		pub, err := sig.ParsePublicKey(alg, raw)
		if err != nil {
			continue
		}
		if pub.Verify(msg, &rs.Sig) {
			counted[valid] = rs.Index
			valid++
		}
	}
	if valid < int(threshold) {
		return ErrSignature
	}
	return nil
}

func seen(counted []uint8, index uint8, key func(int) (sig.Alg, []byte)) bool {
	alg, raw := key(int(index))
	for _, c := range counted {
		a, b := key(int(c))
		if c == index || a == alg && string(b) == string(raw) {
			return true
		}
	}
	return false
}

type Anchor struct {
	Validator op.ValidatorKey
	Freshness op.KeyID
	Endpoint  op.Endpoint
}

func (r *Record) anchorsValid(s *state.State) error {
	current := s.Control().Anchors
	ids := make([]Anchor, len(current))
	for i, a := range current {
		ids[i] = Anchor{Validator: a.Validator, Freshness: s.Key(a.Freshness).ID, Endpoint: a.Endpoint}
	}
	return r.AnchorsValid(ids, func(id op.KeyID) bool {
		_, known := s.KeyByID(id)
		return known
	}, s.Params().NetworkPrefix)
}

func (r *Record) AnchorsValid(current []Anchor, known func(op.KeyID) bool, network params.ULA) error {
	if r.Anchors.Len() == 0 {
		return ErrAnchors
	}
	var keys []op.KeyID
	var validators []op.ValidatorKey
	var endpoints []op.Endpoint
	for c := r.Anchors.Cursor(); c.Next(); {
		a := c.Anchor()
		if a.HasEndpoint && (r.AppVersion == 0 || !authz.PublicAddress(&a.Endpoint.Addr, network) || slices.Contains(endpoints, a.Endpoint)) {
			return ErrAnchors
		}
		if a.HasEndpoint {
			endpoints = append(endpoints, a.Endpoint)
		}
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
		if !known(id) {
			continue
		}
		same := false
		for _, o := range current {
			same = same || (o.Freshness == id && o.Validator == a.Validator && o.Endpoint == a.Endpoint)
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
