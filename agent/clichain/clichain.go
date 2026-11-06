package clichain

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	cmtlight "github.com/cometbft/cometbft/light"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/follow"
	"github.com/crn4/writ/agent/follow/light"
	"github.com/crn4/writ/anchor/cmtblock"
	"github.com/crn4/writ/block"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/ledger"
)

type Chain struct {
	Light config.Light
	Now   func() time.Time
}

func New() *Chain {
	return &Chain{Light: config.Default().Light, Now: time.Now}
}

func (c *Chain) Root(ctx context.Context, l *ledger.Ledger, k *cli.Link) (cli.Head, error) {
	height := int64(l.Height()) + 1
	var errs []error
	for _, u := range k.RPC {
		r, err := light.NewRPC(u, k.Timeout, k.MaxAnswer, k.TLS, nil)
		if err != nil {
			return cli.Head{}, err
		}
		sh, err := r.Commit(ctx, height)
		if err == nil {
			err = light.Root(l, sh, c.Now(), k.TrustPeriod, time.Duration(c.Light.ClockDrift))
		}
		switch {
		case err == nil:
			h, err := cmtblock.Header(sh.Header)
			if err != nil {
				return cli.Head{}, err
			}
			return head(&h), nil
		case errors.Is(err, follow.ErrOld):
			return cli.Head{}, fmt.Errorf("%w; set one with writ chain trust HEIGHT:HASH", err)
		case errors.Is(err, follow.ErrDiverged):
			return cli.Head{}, err
		}
		errs = append(errs, fmt.Errorf("%s: %w", u, err))
	}
	return cli.Head{}, fmt.Errorf("%w: block %d: %w", cli.ErrUnreachable, height, errors.Join(errs...))
}

func (c *Chain) Follow(ctx context.Context, l *ledger.Ledger, k *cli.Link, need uint64) (cli.Head, error) {
	lc := c.Light
	lt, err := light.New(light.Config{ChainID: string(l.State().Control().ChainID), TrustHeight: int64(k.TrustHeight),
		TrustHash: k.TrustHash[:], TrustPeriod: k.TrustPeriod, ClockDrift: time.Duration(lc.ClockDrift), BlockLag: time.Duration(lc.BlockLag),
		Timeout: k.Timeout, MaxAnswer: k.MaxAnswer, Stall: time.Duration(lc.Stall), WitnessWait: time.Duration(lc.WitnessWait),
		Slow: time.Duration(lc.Slow), WitnessTimeout: time.Duration(lc.WitnessTimeout), Bench: time.Duration(lc.Bench),
		BenchMax: time.Duration(lc.BenchMax), Dir: k.Store, RPC: k.RPC, TLS: k.TLS})
	if err != nil {
		return cli.Head{}, classify(err)
	}
	defer lt.Close()
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: k.TLS}}
	sources := make([]follow.Source, 0, len(k.RPC))
	for _, u := range k.RPC {
		s, err := follow.NewHTTPBlocks(u, hc, k.Timeout, k.MaxAnswer)
		if err != nil {
			return cli.Head{}, err
		}
		sources = append(sources, s)
	}
	top, err := follow.New(l, lt, sources, c.Now, k.TrustPeriod).Until(ctx, int64(need), k.Timeout, k.Poll)
	if err != nil {
		return cli.Head{}, classify(err)
	}
	return head(top), nil
}

func classify(err error) error {
	var expired cmtlight.ErrOldHeaderExpired
	switch {
	case errors.As(err, &expired):
		return fmt.Errorf("%w; set a recent trusted block with writ chain trust HEIGHT:HASH", err)
	case light.Fatal(err):
		return err
	}
	return fmt.Errorf("%w: %w", cli.ErrUnreachable, err)
}

func head(h *block.Header) cli.Head {
	out := cli.Head{Height: uint64(h.Height), Time: uint64(h.Time.Seconds)}
	out.Hash, _ = h.Hash()
	return out
}
