package follow

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/ledger"
)

var ErrOld = errors.New("follow: the ledger is older than the trusting period; a trusted header is needed")

func Root(l *ledger.Ledger, sh *types.SignedHeader, now time.Time, trust, drift time.Duration) error {
	if sh == nil || sh.Header == nil || sh.Commit == nil {
		return ErrSource
	}
	h, k := sh.Header, int64(l.Height())+1
	chainID := string(l.State().Control().ChainID)
	if sh.ValidateBasic(chainID) != nil {
		return ErrSource
	}
	vals, ok := validators(l, k-2)
	if !ok || !bytes.Equal(h.ValidatorsHash, vals.Hash()) || vals.VerifyCommitLight(chainID, sh.Commit.BlockID, k, sh.Commit) != nil {
		return ErrSource
	}
	next, ok := validators(l, k-1)
	if !ok || !bytes.Equal(h.NextValidatorsHash, next.Hash()) {
		return ErrSource
	}
	t := h.Time.Unix()
	if t <= 0 || uint64(t) < l.Time() || h.Time.After(now.Add(drift)) {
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

func (f *Follower) Until(ctx context.Context, need int64, wait, poll time.Duration) (*types.Header, error) {
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var top *types.LightBlock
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
	if err := f.reachAll(ctx, top.Header); err != nil {
		return nil, err
	}
	if top.Height < need {
		return nil, ErrBlock
	}
	return top.Header, nil
}

func (f *Follower) reachAll(ctx context.Context, top *types.Header) error {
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
