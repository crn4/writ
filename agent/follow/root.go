package follow

import (
	"bytes"
	"context"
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
	if t <= 0 || uint64(t) < l.Time() || h.Time.After(timeOf(now.Add(drift))) {
		return ErrSource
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

func (f *Follower) Until(ctx context.Context, need int64, wait, poll time.Duration) (*block.Header, error) {
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var top *block.Header
	var waited error
wait:
	for {
		lb, err := f.headers.Latest(wctx, f.now())
		switch {
		case err == nil:
			if top = lb; top.Height >= need {
				break wait
			}
		case Fatal(err):
			return nil, err
		default:
			waited = err
		}
		select {
		case <-wctx.Done():
			break wait
		case <-time.After(poll):
		}
	}
	if top == nil {
		return nil, waited
	}
	if err := f.reachAll(ctx, top); err != nil {
		return nil, err
	}
	if top.Height < need {
		return nil, ErrBlock
	}
	return top, nil
}

func (f *Follower) reachAll(ctx context.Context, top *block.Header) error {
	failed, best := 0, f.writer().Height()
	for int64(f.l.Height()) < top.Height {
		ok, err := f.Reach(ctx, top)
		if h := max(f.writer().Height(), f.l.Height()); h > best {
			failed, best = 0, h
		}
		switch {
		case err != nil && Fatal(err):
			return err
		case err == nil && !ok:
			return ErrBlock
		case err == nil:
		default:
			if failed++; failed >= len(f.sources) || errors.Is(err, ErrBlock) {
				return err
			}
		}
	}
	return nil
}
