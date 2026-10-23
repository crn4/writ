package params

import (
	"errors"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/op"
)

const (
	Day  = 86400
	Hour = 3600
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
	}
}

func (p *Params) Validate() error {
	switch {
	case p.Limits.MaxList < 1, p.Limits.MaxPathDepth < 1,
		p.NotAfterWindow == 0, p.OrphanWindow == 0, p.Quarantine == 0, p.DailyOps == 0,
		p.InviteMaxExpiry == 0, p.NodeLifetimeMax == 0, p.MaxGuards < 0:
		return ErrInvalid
	}
	return nil
}

func (p *Params) Append(dst []byte) []byte {
	dst = codec.AppendArray(dst, 9)
	dst = codec.AppendUint(dst, uint64(p.Limits.MaxList))
	dst = codec.AppendUint(dst, uint64(p.Limits.MaxPathDepth))
	dst = codec.AppendUint(dst, p.NotAfterWindow)
	dst = codec.AppendUint(dst, p.OrphanWindow)
	dst = codec.AppendUint(dst, p.Quarantine)
	dst = codec.AppendUint(dst, uint64(p.DailyOps))
	dst = codec.AppendUint(dst, p.InviteMaxExpiry)
	dst = codec.AppendUint(dst, p.NodeLifetimeMax)
	return codec.AppendUint(dst, uint64(p.MaxGuards))
}
