package chain

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"runtime"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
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
	Log       *slog.Logger
}

func (s *Snapshot) snapshotSources() ([]*follow.HTTPBlocks, func(), error) {
	st, err := s.Genesis.State()
	if err != nil {
		return nil, nil, err
	}
	keys, err := anchortls.Anchors(st)
	if err != nil {
		return nil, nil, err
	}
	keys = anchortls.With(keys, s.Pins)
	client := anchortls.NewClient(anchortls.Client([]byte(s.Genesis.ChainID), func() ([]fresh.Anchor, error) { return keys, nil }, time.Now), s.Options)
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

func (s *Snapshot) Stranded(ctx context.Context, from uint64) bool {
	sources, done, err := s.snapshotSources()
	if err != nil {
		return false
	}
	defer done()
	return follow.Stranded(ctx, sources, from)
}

func (s *Snapshot) Boot(ctx context.Context, dir string, root follow.Trust) (tried, started bool, err error) {
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		return false, false, nil
	}
	blocks, done, err := s.snapshotSources()
	if err != nil {
		return false, false, nil
	}
	defer done()
	sources := make([]follow.SnapshotSource, len(blocks))
	for i, b := range blocks {
		sources[i] = b
	}
	b := follow.Boot{Dir: dir, Genesis: s.Genesis, Root: root, Sources: sources, Now: time.Now, Trust: s.Trust, Drift: s.Drift, Max: s.Max, Threads: min(4, runtime.GOMAXPROCS(0)),
		Round: s.For, Pause: s.Pause, Longest: s.Longest, Failed: func(round int, err error) {
			s.Log.Warn("no snapshot taken yet; asking the anchors again", "round", round+1, "err", err)
		}}
	if s.Once {
		b.Pause = 0
	}
	start := time.Now()
	h, err := b.Run(ctx)
	switch {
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
	s.Log.Info("started from a snapshot", "height", h, "trusted", root.Height, "took", time.Since(start))
	return true, true, nil
}
