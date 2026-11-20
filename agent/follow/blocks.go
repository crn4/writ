package follow

import "github.com/crn4/writ/snapstart"

var (
	ErrAnswer  = snapstart.ErrAnswer
	ErrConfig  = snapstart.ErrConfig
	ErrTooLong = snapstart.ErrTooLong
)

type HTTPBlocks = snapstart.HTTPBlocks

var (
	NewHTTPBlocks = snapstart.NewHTTPBlocks
	DecodePage    = snapstart.DecodePage
	DecodePiece   = snapstart.DecodePiece
)
