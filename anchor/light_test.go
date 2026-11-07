package anchor

import (
	"bytes"
	"context"
	"errors"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	cmtmath "github.com/cometbft/cometbft/libs/math"
	"github.com/cometbft/cometbft/light"
	lightdb "github.com/cometbft/cometbft/light/store/db"

	"github.com/crn4/writ/fresh"
)

var ErrHeader = errors.New("anchor: the header does not match the verified one")

var trustLevel = cmtmath.Fraction{Numerator: 2, Denominator: 3}

type LightConfig struct {
	Timeout    time.Duration
	ClockDrift time.Duration
}

type LightCheck struct {
	c   *light.Client
	cfg LightConfig
	now func() time.Time
}

func NewLightCheck(chainID string, trust light.TrustOptions, primary string, witnesses []string,
	cfg LightConfig, now func() time.Time) (*LightCheck, error) {
	if cfg.Timeout <= 0 || cfg.ClockDrift <= 0 {
		return nil, ErrConfig
	}
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Timeout)
	defer cancel()
	c, err := light.NewHTTPClient(ctx, chainID, trust, primary, witnesses, lightdb.New(dbm.NewMemDB(), chainID),
		light.SkippingVerification(trustLevel), light.MaxClockDrift(cfg.ClockDrift))
	if err != nil {
		return nil, err
	}
	return &LightCheck{c: c, cfg: cfg, now: now}, nil
}

func (l *LightCheck) Check(height uint64, hash [32]byte) (fresh.Head, error) {
	if height == 0 || height > 1<<62 {
		return fresh.Head{}, ErrHeader
	}
	ctx, cancel := context.WithTimeout(context.Background(), l.cfg.Timeout)
	defer cancel()
	lb, err := l.c.VerifyLightBlockAtHeight(ctx, int64(height), l.now())
	if err != nil {
		return fresh.Head{}, err
	}
	if !bytes.Equal(lb.Hash(), hash[:]) || lb.Time.Unix() <= 0 {
		return fresh.Head{}, ErrHeader
	}
	return fresh.Head{Height: height, Time: uint64(lb.Time.Unix())}, nil
}
