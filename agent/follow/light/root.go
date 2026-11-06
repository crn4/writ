package light

import (
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/ledger"
)

func Root(l *ledger.Ledger, sh *types.SignedHeader, now time.Time, trust, drift time.Duration) error {
	if sh == nil || sh.Header == nil || sh.Commit == nil {
		return follow.ErrSource
	}
	h, err := cmtblock.Header(sh.Header)
	if err != nil {
		return follow.ErrSource
	}
	c, err := cmtblock.Commit(sh.Commit)
	if err != nil {
		return follow.ErrSource
	}
	return follow.RootBlock(l, &h, &c, now, trust, drift)
}
