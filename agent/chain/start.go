package chain

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/state"
)

type Snapshot struct {
	Genesis   *genesis.Genesis
	Pins      []fresh.Anchor
	URLs      []string
	Options   anchortls.Options
	Timeout   time.Duration
	MaxAnswer int64
	Trust     time.Duration
	Drift     time.Duration
	Max       uint64
	For       time.Duration
	Pause     time.Duration
	Longest   time.Duration
	Once      bool
	Rounds    int
	Term      func(fails int) time.Duration
	Replace   func(from, to string) error
	Waiting   func(on bool, err error)
	Now       func() time.Time
	Log       *slog.Logger
}

func BesideURLs(st *state.State, boot []roster.Boot, relayPort uint16, configured []string) []string {
	out := slices.Clone(configured)
	r := roster.Build(st, boot, relayPort)
	for i := range r.Entries {
		if u := r.Entries[i].URL; u != "" && !slices.Contains(out, u) {
			out = append(out, u)
		}
	}
	return out
}

func (s *Snapshot) snapshotSources(extra []fresh.Anchor) ([]*follow.HTTPBlocks, func(), error) {
	st, err := s.Genesis.State()
	if err != nil {
		return nil, nil, err
	}
	keys, err := anchortls.Anchors(st)
	if err != nil {
		return nil, nil, err
	}
	keys = anchortls.With(anchortls.With(keys, s.Pins), extra)
	client := anchortls.NewClient(anchortls.Client([]byte(s.Genesis.ChainID), func() ([]fresh.Anchor, error) { return keys, nil }, s.now()), s.Options)
	var sources []*follow.HTTPBlocks
	for _, u := range s.URLs {
		src, err := follow.NewHTTPBlocks(u, client, s.Timeout, s.MaxAnswer)
		if err != nil {
			client.CloseIdleConnections()
			return nil, nil, err
		}
		sources = append(sources, src)
	}
	return sources, client.CloseIdleConnections, nil
}

func (s *Snapshot) Boot(ctx context.Context, dir string, root follow.Trust) (tried, started bool, err error) {
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	h, took, _, err := s.run(ctx, dir, root, false, nil, nil)
	switch {
	case errors.Is(err, errSources):
		return false, false, nil
	case err != nil && ctx.Err() != nil:
		s.Log.Info("the snapshot attempt stopped")
		return true, false, nil
	case errors.Is(err, follow.ErrBusy):
		s.Log.Warn("no snapshot taken; the start fails and the next one asks again", "err", err)
		return true, false, err
	case err != nil:
		s.Log.Warn("not started from a snapshot; the ledger is replayed from the genesis", "err", err)
		return true, false, nil
	}
	s.Log.Info("started from a snapshot", "height", h, "trusted", root.Height, "took", took)
	return true, true, nil
}

type Beside struct {
	Replaced  bool
	Stranding bool
	Fails     int
}

func (s *Snapshot) Beside(ctx context.Context, dir string, root follow.Trust, below uint64, keys []fresh.Anchor, before func() error) (Beside, error) {
	h, took, fails, err := s.run(ctx, dir, root, true, keys, before)
	if err == nil {
		s.Log.Info("started from a snapshot beside the ledger below the trusted block", "height", h, "ledger", below, "trusted", root.Height, "took", took)
		return Beside{Replaced: true}, nil
	}
	return s.besideFailed(ctx.Err() != nil, err, fails, below, root)
}

func (s *Snapshot) besideFailed(stopped bool, err error, fails int, below uint64, root follow.Trust) (Beside, error) {
	if !stopped && errors.Is(err, anchortls.ErrExpired) {
		s.Log.Warn("an anchor's TLS binding looked expired by this device's clock; the clock may be ahead", "now", s.now()())
	}
	next := "and the node stops for its next start if it cannot reach the trusted block"
	after := next
	if s.Once {
		next, after = "and the next start asks again", "and the first start after the term asks again"
	}
	switch {
	case errors.Is(err, follow.ErrNoTerm):
		s.Log.Error("a start beside the ledger has no term for a refusal; no snapshot is taken", "err", err)
		return Beside{}, err
	case errors.Is(err, ledger.ErrSwap):
		s.Log.Error("the ledger was moved aside for one from a snapshot and could not be put back", "err", err)
		return Beside{}, err
	case stopped:
		s.Log.Info("the snapshot attempt stopped; the ledger stays below the trusted block", "ledger", below, "trusted", root.Height)
		return Beside{}, nil
	case errors.Is(err, follow.ErrRefused):
		s.Log.Warn("an earlier start refused this trusted block from a snapshot (the anchors signed another block at its height, it was older than the trusting period by this device's clock, or the snapshot ran rules this release does not implement and a new release is needed); no snapshot is taken before that refusal's term ends, the ledger stays below the trusted block, "+after, "ledger", below, "trusted", root.Height, "err", err, "failed", fails)
		return Beside{Stranding: true, Fails: fails}, nil
	case errors.Is(err, follow.ErrSettled):
		s.Log.Warn("no ledger taken from a snapshot: it runs rules this release does not implement; a new release is needed, the ledger stays below the trusted block, no snapshot is taken before the term of this refusal ends, "+after, "ledger", below, "trusted", root.Height, "failed", fails, "err", err)
		return Beside{Stranding: true, Fails: fails}, nil
	case errors.Is(err, follow.ErrTried):
		s.Log.Warn("the last attempt to take a ledger from a snapshot did not finish; this start keeps the ledger below the trusted block, "+next, "ledger", below, "trusted", root.Height, "failed", fails)
		return Beside{Stranding: true, Fails: fails}, nil
	}
	if errors.Is(err, follow.ErrRoot) || errors.Is(err, follow.ErrExpired) {
		next = "no snapshot is taken before the term of this refusal ends, " + after
	}
	s.Log.Warn("no ledger taken from a snapshot; the ledger stays below the trusted block, "+next, "ledger", below, "trusted", root.Height, "failed", fails, "err", err)
	return Beside{Stranding: true, Fails: fails}, nil
}

func (s *Snapshot) now() func() time.Time {
	if s.Now == nil {
		return time.Now
	}
	return s.Now
}

var errSources = errors.New("agent: no snapshot sources")

func (s *Snapshot) run(ctx context.Context, dir string, root follow.Trust, beside bool, extra []fresh.Anchor, before func() error) (uint64, time.Duration, int, error) {
	blocks, done, err := s.snapshotSources(extra)
	if err != nil {
		return 0, 0, 0, errors.Join(errSources, err)
	}
	defer done()
	sources := make([]follow.SnapshotSource, len(blocks))
	for i, b := range blocks {
		sources[i] = b
	}
	b := follow.Boot{Dir: dir, Genesis: s.Genesis, Root: root, Sources: sources, Now: s.now(), Trust: s.Trust, Drift: s.Drift, Max: s.Max, Threads: min(4, runtime.GOMAXPROCS(0)),
		Round: s.For, Pause: s.Pause, Longest: s.Longest, Beside: beside, Term: s.Term, Before: before, Replace: s.Replace, Failed: func(round int, err error) {
			s.Log.Warn("no snapshot taken yet; asking the anchors again", "round", round+1, "err", err)
			s.wait(true, err)
		}}
	if beside {
		b.Rounds = s.Rounds
	}
	if s.Once || beside && s.Rounds < 2 {
		b.Pause = 0
	}
	start := time.Now()
	s.wait(true, nil)
	defer s.wait(false, nil)
	h, err := b.Run(ctx)
	return h, time.Since(start), b.Fails(), err
}

func (s *Snapshot) wait(on bool, err error) {
	if s.Waiting != nil {
		s.Waiting(on, err)
	}
}
