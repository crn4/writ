package anchor

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/snapshot"
	"github.com/crn4/writ/state"
)

var (
	ErrSnapshotPanic = errors.New("anchor: the snapshot writer panicked")
	ErrSnapshotHead  = errors.New("anchor: the snapshot file is not the one its name gives")
	ErrSnapshotPrune = errors.New("anchor: the snapshot is written, but older files are not removed")
)

type Skipped struct {
	Height int64
	Err    error
}

type snapshots struct {
	p        snapshot.Params
	genesis  []byte
	origin   [sha256.Size]byte
	off      bool
	prev     []snapshot.Entry
	file     []byte
	applied  []snapshot.Entry
	arena    []byte
	ops      int
	triedAt  uint64
	tried    bool
	last     int64
	lastAt   uint64
	before   []state.Anchor
	b        snapshot.Builder
	onResult func(height int64, took time.Duration, err error)
}

func (s *snapshots) Ops(yield func(snapshot.Entry) bool) error {
	for _, e := range s.prev {
		if !yield(e) {
			return nil
		}
	}
	for _, e := range s.applied {
		if !yield(e) {
			return nil
		}
	}
	return nil
}

func (s *snapshots) setGenesis(g *genesis.Genesis) error {
	b, err := genesis.Marshal(g)
	if err != nil {
		return err
	}
	s.genesis, s.origin = b, sha256.Sum256(b)
	return nil
}

func (s *snapshots) record(height, t uint64, txs [][]byte, errs []error) {
	if s.off {
		return
	}
	for i, tx := range txs {
		if errs[i] != nil {
			continue
		}
		at := len(s.arena)
		s.arena = append(s.arena, tx...)
		s.applied = append(s.applied, snapshot.Entry{Height: height, Time: t, Tx: s.arena[at:len(s.arena):len(s.arena)]})
		s.ops++
	}
}

func (s *snapshots) due(cfg *Config, t uint64, setChanged bool) bool {
	if s.off || s.genesis == nil || t < s.triedAt {
		return false
	}
	if s.last == 0 && !s.tried || setChanged {
		return true
	}
	since := t - s.triedAt
	return since >= cfg.SnapshotMinSeconds && (s.ops >= cfg.SnapshotOps || since >= cfg.SnapshotSeconds)
}

func (a *App) snapshot() {
	sn := &a.snaps
	sn.ops, sn.triedAt, sn.tried = 0, a.time, true
	begin := time.Now()
	err := a.writeSnapshot()
	if sn.onResult != nil {
		sn.onResult(a.height, time.Since(begin), err)
	}
}

func (a *App) writeSnapshot() (err error) {
	sn := &a.snaps
	defer func() {
		if r := recover(); r != nil {
			sn.b = snapshot.Builder{}
			err = fmt.Errorf("%w: %v", ErrSnapshotPanic, r)
		}
	}()
	prev, err := snapshot.AnchorsOf(a.s, sn.before)
	if err != nil {
		return err
	}
	in := snapshot.Input{State: a.s, Height: uint64(a.height), Time: a.time, AnchorsPrev: prev, Genesis: sn.genesis, Source: sn}
	f, err := sn.b.Build(&in, &sn.p)
	if err != nil {
		return err
	}
	b := f.Append(nil)
	res, err := snapshot.Verify(b, &snapshot.Trust{OriginGenesis: sn.origin, ChainID: a.s.ChainID(), Height: uint64(a.height),
		Time: a.time, AppHash: a.hash, HasAppHash: true}, &sn.p)
	if err != nil {
		return err
	}
	carried := carriedOf(res.Index)
	if err := a.store.Save(a.height, b); err != nil {
		return err
	}
	sn.prev, sn.file, sn.applied, sn.arena = carried, b, sn.applied[:0], sn.arena[:0]
	sn.last, sn.lastAt = a.height, a.time
	old, bytes, err := a.store.Prune(a.height, a.time, a.window(), a.checked.Load(), a.budget())
	if a.onBytes != nil && a.budget() > 0 {
		a.onBytes(old, bytes, a.budget())
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSnapshotPrune, err)
	}
	if err := a.retainFrom(old); err != nil {
		return fmt.Errorf("%w: %w", ErrRetainCheck, err)
	}
	return nil
}

func (a *App) loadSnapshot() error {
	heights, err := a.store.Heights()
	if err != nil {
		return err
	}
	for i := len(heights) - 1; i >= 0; i-- {
		h := heights[i]
		err := a.loadFile(h)
		if err == nil {
			a.store.Loaded(h, a.time, heights[:i])
			return nil
		}
		a.skipped = append(a.skipped, Skipped{h, err})
	}
	return nil
}

func (a *App) loadFile(height int64) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: %v", ErrSnapshotPanic, r)
		}
	}()
	b, err := a.store.Read(height)
	if err != nil {
		return err
	}
	sn := &a.snaps
	f, err := snapshot.DecodeFileV2(b, &sn.p)
	if err != nil {
		return err
	}
	m := &f.Manifest
	if m.Height != uint64(height) || m.Regenesis != 0 {
		return ErrSnapshotHead
	}
	v, err := snapshot.NewVerifier(&sn.p)
	if err != nil {
		return err
	}
	res, err := v.Verify(b, &snapshot.Trust{OriginGenesis: f.Control.GenesisHash, ChainID: m.ChainID, Height: m.Height,
		Time: m.Time, AppHash: m.AppHash, HasAppHash: true})
	if err != nil {
		return err
	}
	_, canon, err := f.Control.Origin()
	if err != nil {
		return err
	}
	prev := make([]fresh.Anchor, 0, m.AnchorsPrev.Len())
	prevVals := make([]op.ValidatorKey, 0, m.AnchorsPrev.Len())
	var prevEnds []op.Endpoint
	for c := m.AnchorsPrev.Cursor(); c.Next(); {
		an := c.Anchor()
		prevVals = append(prevVals, an.Validator)
		if an.HasEndpoint {
			prevEnds = append(prevEnds, an.Endpoint)
		}
		k := an.Freshness
		p, err := sig.ParsePublicKey(k.Alg, k.Bytes)
		if err != nil {
			return err
		}
		prev = append(prev, fresh.Anchor{ID: k.ID(), Key: p})
	}
	sn.genesis, sn.origin = canon, f.Control.GenesisHash
	sn.prev, sn.file, sn.triedAt, sn.last, sn.lastAt = carriedOf(res.Index), b, m.Time, height, m.Time
	a.s, a.height, a.time, a.hash, a.prevSet, a.prevVals = res.State, int64(m.Height), m.Time, m.AppHash, prev, prevVals
	a.prevEnds = prevEnds
	return nil
}

func carriedOf(ix *snapshot.Index) []snapshot.Entry {
	out := make([]snapshot.Entry, ix.Len())
	for i := range out {
		o := ix.Op(uint32(i))
		tx := ix.Tx(uint32(i))
		out[i] = snapshot.Entry{Height: o.Height, Time: o.Time, Tx: tx[:len(tx):len(tx)]}
	}
	return out
}
