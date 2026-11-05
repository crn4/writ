package regenfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/regen"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

const exportVersion = 1

var ErrExport = errors.New("regenfile: malformed export")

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

var ErrGenesis = errors.New("regenfile: the genesis state does not match its record")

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

func (rs *Genesis) Open() (*regen.Record, *state.State, uint64, error) {
	f, err := snapshot.DecodeFile(rs.State)
	if err != nil {
		return nil, nil, 0, err
	}
	s, err := f.State()
	if err != nil {
		return nil, nil, 0, err
	}
	lim := s.Params().Limits
	r, err := regen.Decode(rs.Record, &lim)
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
