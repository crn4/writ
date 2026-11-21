package follow

import (
	"context"
	"errors"

	"github.com/crn4/writ/snapstart"
)

var (
	ErrAnswer    = snapstart.ErrAnswer
	ErrConfig    = snapstart.ErrConfig
	ErrTooLong   = snapstart.ErrTooLong
	ErrBelowBase = snapstart.ErrBelowBase
)

type HTTPBlocks = snapstart.HTTPBlocks

var (
	NewHTTPBlocks = snapstart.NewHTTPBlocks
	DecodePage    = snapstart.DecodePage
	DecodePiece   = snapstart.DecodePiece
)

func Stranded(sources []*HTTPBlocks, from uint64) bool {
	below := false
	for _, s := range sources {
		_, err := s.Through(context.Background(), int64(from), int64(from)+1)
		if err == nil {
			return false
		}
		below = below || errors.Is(err, ErrBelowBase)
	}
	return below
}
