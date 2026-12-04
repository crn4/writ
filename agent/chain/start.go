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

func (s *Snapshot) Boot(ctx context.Context, dir string, root follow.Trust) (tried, started bool) {
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		return false, false
	}
	blocks, done, err := s.snapshotSources()
	if err != nil {
		return false, false
	}
	defer done()
	sources := make([]follow.SnapshotSource, len(blocks))
	for i, b := range blocks {
		sources[i] = b
	}
	b := follow.Boot{Dir: dir, Genesis: s.Genesis, Root: root, Sources: sources, Now: time.Now, Trust: s.Trust, Drift: s.Drift, Max: s.Max, Threads: min(4, runtime.GOMAXPROCS(0))}
	try, cancel := context.WithTimeout(ctx, s.For)
	defer cancel()
	start := time.Now()
	h, err := b.Run(try)
	if err != nil && ctx.Err() != nil {
		s.Log.Info("the snapshot attempt stopped")
		return true, false
	}
	if err != nil {
		s.Log.Warn("not started from a snapshot; the ledger is replayed from the genesis", "err", err)
		return true, false
	}
	s.Log.Info("started from a snapshot", "height", h, "trusted", root.Height, "took", time.Since(start))
	return true, true
}
