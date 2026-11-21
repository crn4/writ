package anchor

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

var (
	ErrRetainCheck    = errors.New("anchor: the snapshot is written, but the check before deleting blocks failed; no block is deleted")
	ErrRetainMismatch = errors.New("anchor: the newest snapshot rebuilt from the oldest kept one and the blocks between them differs; no block is deleted")
	ErrRetainBlocks   = errors.New("anchor: a block between the oldest kept snapshot and the newest one is missing")
)

type entries []snapshot.Entry

func (e entries) Ops(yield func(snapshot.Entry) bool) error {
	for _, x := range e {
		if !yield(x) {
			return nil
		}
	}
	return nil
}

func rebuild(old []byte, newest []byte, to int64, blocks blockStore, p *snapshot.Params) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %v", ErrSnapshotPanic, r)
		}
	}()
	f, err := snapshot.DecodeFileV2(old, p)
	if err != nil {
		return err
	}
	m := &f.Manifest
	ver, err := snapshot.NewVerifier(p)
	if err != nil {
		return err
	}
	res, err := ver.Verify(old, &snapshot.Trust{OriginGenesis: f.Control.GenesisHash, ChainID: m.ChainID, Height: m.Height,
		Time: m.Time, AppHash: m.AppHash, HasAppHash: true})
	if err != nil {
		return err
	}
	_, canon, err := f.Control.Origin()
	if err != nil {
		return err
	}
	s := res.State
	chain := fold.NewChain(s, fold.Ed25519P256{}, m.Time)
	src := entries(carriedOf(res.Index))
	var before []state.Anchor
	t := m.Time
	for h := int64(m.Height) + 1; h <= to; h++ {
		b := blocks.LoadBlock(h)
		if b == nil {
			return fmt.Errorf("%w: %d", ErrRetainBlocks, h)
		}
		if t, err = seconds(b.Time); err != nil {
			return err
		}
		txs := b.Txs.ToSliceOfBytes()
		errs := make([]error, len(txs))
		before = slices.Clone(s.Control().Anchors)
		if _, err := chain.Finalize(txs, t, errs); err != nil {
			return err
		}
		for i, tx := range txs {
			if errs[i] == nil {
				src = append(src, snapshot.Entry{Height: uint64(h), Time: t, Tx: tx})
			}
		}
	}
	if int64(m.Height) >= to {
		return fmt.Errorf("%w: the oldest kept snapshot %d is not below %d", ErrRetainMismatch, m.Height, to)
	}
	prev, err := snapshot.AnchorsOf(s, before)
	if err != nil {
		return err
	}
	g, err := snapshot.Build(&snapshot.Input{State: s, Height: uint64(to), Time: t, AnchorsPrev: prev, Genesis: canon, Source: src}, p)
	if err != nil {
		return err
	}
	if !bytes.Equal(g.Append(nil), newest) {
		return fmt.Errorf("%w: from %d to %d", ErrRetainMismatch, m.Height, to)
	}
	return nil
}

func (a *App) retainFrom(old int64) error {
	if !a.cfg.Retain || old <= 0 || old == a.checked.Load() || a.blocks == nil || a.mismatched.Load() || !a.rebuilding.CompareAndSwap(false, true) {
		return nil
	}
	newest := a.store.Newest()
	ob, err := a.store.Read(old)
	var nb []byte
	if err == nil {
		nb, err = a.store.Read(newest)
	}
	if err == nil && newest <= old {
		err = fmt.Errorf("%w: the newest snapshot %d is not above %d", ErrRetainMismatch, newest, old)
	}
	if err != nil {
		a.rebuilding.Store(false)
		return err
	}
	p, blocks, report := a.snaps.p, a.blocks, a.onRetain
	a.rebuilds.Add(1)
	go func() {
		defer a.rebuilds.Done()
		defer a.rebuilding.Store(false)
		begin := time.Now()
		err := rebuild(ob, nb, newest, blocks, &p)
		switch {
		case err == nil:
			a.checked.Store(old)
		case errors.Is(err, ErrRetainMismatch):
			a.mismatched.Store(true)
		}
		if report != nil {
			report(old, newest, time.Since(begin), err)
		}
	}()
	return nil
}

func (a *App) retainHeight() int64 {
	c := a.checked.Load()
	if c == 0 {
		return 0
	}
	return min(c, a.store.Oldest())
}

func (a *App) window() uint64 {
	if !a.cfg.Retain {
		return 0
	}
	return a.cfg.RetainSeconds
}

func (a *App) budget() int64 {
	if !a.cfg.Retain || a.blocks == nil {
		return 0
	}
	return a.cfg.RetainBytes
}

func (a *App) count() {
	if a.budget() > 0 && a.height > 0 {
		a.store.Count(a.blocks, a.height)
	}
}

func (a *App) retainAtStart() error {
	a.count()
	_, old, _ := retention(a.store.good, a.store.keep, a.window(), a.budget(), a.store.cum)
	return a.retainFrom(old)
}
