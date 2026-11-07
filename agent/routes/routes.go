package routes

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"

	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

const entrySize = 192

var (
	ErrFile  = errors.New("routes: invalid route file")
	ErrOwner = errors.New("routes: the route file and its directory must belong to root and be writable by no one else")
)

type entry struct {
	Gateway string `json:"gateway"`
	Prefix  string `json:"prefix"`
}

type file struct {
	Routes []entry `json:"routes"`
}

func ParseGateway(s string) (op.KeyID, error) {
	var id op.KeyID
	if len(s) != 2*len(id) {
		return id, ErrFile
	}
	if _, err := hex.Decode(id[:], []byte(s)); err != nil {
		return id, ErrFile
	}
	return id, nil
}

func ParsePrefix(s string) (op.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return op.Prefix{}, ErrFile
	}
	var o op.Prefix
	if p.Addr().Is4() {
		a := p.Addr().As4()
		copy(o.Addr[:], a[:])
		o.Size = 4
	} else {
		o.Addr, o.Size = p.Addr().As16(), 16
	}
	o.Bits = uint8(p.Bits())
	return o, nil
}

func Parse(b []byte, network params.ULA, max int) ([]dataplane.Choice, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var f file
	if err := d.Decode(&f); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFile, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrFile
	}
	if len(f.Routes) > max {
		return nil, dataplane.ErrChoice
	}
	choice := make([]dataplane.Choice, len(f.Routes))
	for i, e := range f.Routes {
		var err error
		if choice[i].Gateway, err = ParseGateway(e.Gateway); err != nil {
			return nil, err
		}
		if choice[i].Prefix, err = ParsePrefix(e.Prefix); err != nil {
			return nil, err
		}
	}
	if err := dataplane.CheckChoice(network, choice, max); err != nil {
		return nil, err
	}
	sortChoice(choice)
	return choice, nil
}

func sortChoice(c []dataplane.Choice) {
	slices.SortFunc(c, func(a, b dataplane.Choice) int {
		if r := bytes.Compare(a.Gateway[:], b.Gateway[:]); r != 0 {
			return r
		}
		if r := cmp.Compare(a.Prefix.Size, b.Prefix.Size); r != 0 {
			return r
		}
		if r := bytes.Compare(a.Prefix.Addr[:], b.Prefix.Addr[:]); r != 0 {
			return r
		}
		return cmp.Compare(a.Prefix.Bits, b.Prefix.Bits)
	})
}

func Encode(choice []dataplane.Choice) []byte {
	c := slices.Clone(choice)
	sortChoice(c)
	f := file{Routes: make([]entry, len(c))}
	for i := range c {
		f.Routes[i] = entry{hex.EncodeToString(c[i].Gateway[:]), dataplane.NetPrefix(c[i].Prefix).String()}
	}
	b, _ := json.MarshalIndent(f, "", "  ")
	return append(b, '\n')
}
