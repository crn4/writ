package follow

import (
	"bytes"
	"errors"
	"time"

	"github.com/crn4/writ/block"
	"github.com/crn4/writ/ledger"
)

var ErrOld = errors.New("follow: the ledger is older than the trusting period; a trusted header is needed")

func RootBlock(l *ledger.Ledger, h *block.Header, c *block.Commit, now time.Time, trust, drift time.Duration) error {
	k := int64(l.Height()) + 1
	chainID := l.State().Control().ChainID
	vals, ok := validators(l, k-2)
	if !ok || h.Height != k {
		return ErrSource
	}
	if _, err := block.VerifySigned(chainID, h, c, vals); err != nil {
		return ErrSource
	}
	next, ok := validators(l, k-1)
	if !ok || !next.Names(h.NextValidators) {
		return ErrSource
	}
	t := h.Time.Seconds
	if t <= 0 || uint64(t) < l.Time() {
		return ErrSource
	}
	if h.Time.After(timeOf(now.Add(drift))) {
		return ErrAhead
	}
	if own := l.State().AppHash(); !bytes.Equal(h.AppHash, own[:]) {
		return ErrDiverged
	}
	if now.Sub(time.Unix(int64(l.Time()), 0)) >= trust {
		return ErrOld
	}
	return nil
}

func timeOf(t time.Time) block.Time {
	return block.Time{Seconds: t.Unix(), Nanos: uint32(t.Nanosecond())}
}
