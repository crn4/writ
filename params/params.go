package params

import (
	"errors"
	"math"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
)

const (
	Day       = 86400
	Hour      = 3600
	GuardsCap = 3
)

var ErrInvalid = errors.New("params: invalid network parameters")

type Params struct {
	Limits          op.Limits
	NotAfterWindow  uint64
	OrphanWindow    uint64
	Quarantine      uint64
	DailyOps        uint32
	InviteMaxExpiry uint64
	NodeLifetimeMax uint64
	MaxGuards       int
	NetworkPrefix   ULA
	NetworkName     Label
}

func Default() Params {
	return Params{
		Limits:          op.Limits{MaxList: 256, MaxPathDepth: 8},
		NotAfterWindow:  7 * Day,
		OrphanWindow:    7 * Day,
		Quarantine:      7 * Day,
		DailyOps:        1000,
		InviteMaxExpiry: 7 * Day,
		NodeLifetimeMax: 24 * Hour,
		MaxGuards:       3,
		NetworkPrefix:   ULA{0xfd},
		NetworkName:     MustLabel("writ"),
	}
}

func (p *Params) Validate() error {
	switch {
	case p.Limits.MaxList < 1, p.Limits.MaxPathDepth < 1,
		p.NotAfterWindow == 0, p.OrphanWindow == 0, p.Quarantine == 0, p.DailyOps == 0,
		p.InviteMaxExpiry == 0, p.NodeLifetimeMax == 0, p.MaxGuards < 0, p.MaxGuards > GuardsCap, !p.NetworkPrefix.Valid(), !p.NetworkName.Valid():
		return ErrInvalid
	}
	return nil
}

func (p *Params) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 11)
	dst = codec.AppendUint(dst, uint64(p.Limits.MaxList))
	dst = codec.AppendUint(dst, uint64(p.Limits.MaxPathDepth))
	dst = codec.AppendUint(dst, p.NotAfterWindow)
	dst = codec.AppendUint(dst, p.OrphanWindow)
	dst = codec.AppendUint(dst, p.Quarantine)
	dst = codec.AppendUint(dst, uint64(p.DailyOps))
	dst = codec.AppendUint(dst, p.InviteMaxExpiry)
	dst = codec.AppendUint(dst, p.NodeLifetimeMax)
	dst = codec.AppendUint(dst, uint64(p.MaxGuards))
	dst = codec.AppendBytes(dst, p.NetworkPrefix[:])
	return codec.AppendLabel(dst, p.NetworkName.Bytes())
}

func Decode(d *codec.Decoder) (Params, error) {
	var p Params
	if err := d.ArrayOf(11); err != nil {
		return p, err
	}
	var v [9]uint64
	for i := range v {
		x, err := d.Uint()
		if err != nil {
			return p, err
		}
		v[i] = x
	}
	if v[0] > math.MaxInt32 || v[1] > math.MaxInt32 || v[5] > math.MaxUint32 || v[8] > math.MaxInt32 {
		return p, ErrInvalid
	}
	p = Params{
		Limits:         op.Limits{MaxList: int(v[0]), MaxPathDepth: int(v[1])},
		NotAfterWindow: v[2], OrphanWindow: v[3], Quarantine: v[4], DailyOps: uint32(v[5]),
		InviteMaxExpiry: v[6], NodeLifetimeMax: v[7], MaxGuards: int(v[8]),
	}
	if err := d.FixedBytes(p.NetworkPrefix[:]); err != nil {
		return p, err
	}
	name, err := d.Label()
	if err != nil {
		return p, err
	}
	if p.NetworkName, err = NewLabel(name); err != nil {
		return p, err
	}
	return p, p.Validate()
}
