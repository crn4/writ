package params

import (
	"errors"

	"github.com/crn4/writ/codec"
)

var ErrLabel = errors.New("params: the network name is not a label")

type Label struct {
	n uint8
	b [codec.MaxLabelSize]byte
}

func NewLabel(b []byte) (Label, error) {
	var l Label
	if !codec.ValidLabel(b) {
		return l, ErrLabel
	}
	l.n = uint8(copy(l.b[:], b))
	return l, nil
}

func MustLabel(s string) Label {
	l, err := NewLabel([]byte(s))
	if err != nil {
		panic(err)
	}
	return l
}

func (l *Label) Bytes() []byte { return l.b[:l.n] }

func (l Label) Valid() bool { return l.n > 0 }

func (l Label) MarshalText() ([]byte, error) {
	if !l.Valid() {
		return nil, ErrLabel
	}
	return l.b[:l.n:l.n], nil
}

func (l *Label) UnmarshalText(b []byte) error {
	v, err := NewLabel(b)
	if err != nil {
		return err
	}
	*l = v
	return nil
}
