package chain

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/gate"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/roster"
	"github.com/crn4/writ/state"
)

type LiveConfig struct {
	ChainID      []byte
	Ledger       *ledger.Ledger
	Pins         []fresh.Anchor
	Boot         []roster.Boot
	RelayPort    uint16
	Options      anchortls.Options
	FreshTimeout time.Duration
	Blocks       time.Duration
	MaxAnswer    int64
	MaxStatus    int64
	Check        time.Duration
	Source       string
	AnchorKeys   func(*state.State) ([]fresh.Anchor, error)
	Ctx          context.Context
	Log          *slog.Logger
}

type Live struct {
	Ledger   *ledger.Ledger
	Pinned   *follow.Pinned
	Gate     *gate.Gate
	HTTP     *http.Client
	fresh    *http.Client
	Settings LiveConfig
	keys     atomic.Pointer[[]fresh.Anchor]
	roster   atomic.Pointer[roster.Roster]
	onRoster func(*roster.Roster)
	rostered uint64
	unpinned bool
	timed    bool
	upgrade  atomic.Bool
}

func NewLive(cfg LiveConfig) (*Live, []follow.Through, []follow.Tip, []gate.Entry, error) {
	l := &Live{Ledger: cfg.Ledger, Settings: cfg, rostered: cfg.Ledger.Height()}
	if err := l.publish(false); err != nil {
		return nil, nil, nil, nil, err
	}
	l.HTTP = anchortls.NewClient(anchortls.Client(cfg.ChainID, l.Keys, l.Now), cfg.Options)
	l.fresh = anchortls.WithTimeout(l.HTTP, cfg.FreshTimeout)
	r := l.build()
	sources, tips, endpoints, err := l.links(&r)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	l.roster.Store(&r)
	return l, sources, tips, endpoints, nil
}

func (l *Live) Now() time.Time { return l.Gate.Now() }

func (l *Live) Keys() ([]fresh.Anchor, error) {
	if k := l.keys.Load(); k != nil {
		return *k, nil
	}
	return nil, ErrKeys
}

func (l *Live) publish(trusted bool) error {
	keys := l.Settings.AnchorKeys
	if keys == nil {
		keys = gate.Anchors
	}
	k, err := keys(l.Ledger.State())
	if err != nil {
		return err
	}
	if !trusted {
		k = anchortls.With(k, l.Settings.Pins)
	}
	l.keys.Store(&k)
	return nil
}

func (l *Live) Roster() *roster.Roster { return l.roster.Load() }

func (l *Live) SetOnRoster(f func(*roster.Roster)) { l.onRoster = f }

func (l *Live) build() roster.Roster {
	r := roster.Build(l.Ledger.State(), l.Settings.Boot, l.Settings.RelayPort)
	if r.Ignored > 0 {
		if old := l.roster.Load(); old == nil {
			l.Settings.Log.Info("the anchors of the "+l.Settings.Source+" are only the first contact: every anchor of the set has an address in the state", "listed", r.Ignored)
		} else if old.Ignored == 0 {
			l.Settings.Log.Warn("the anchors of the "+l.Settings.Source+" are not used: every anchor of the set has an address in the state", "listed", r.Ignored)
		}
	}
	return r
}

func (l *Live) links(r *roster.Roster) ([]follow.Through, []follow.Tip, []gate.Entry, error) {
	sources := make([]follow.Through, 0, len(r.Entries))
	var tips []follow.Tip
	endpoints := make([]gate.Entry, 0, len(r.Entries))
	for i := range r.Entries {
		e := &r.Entries[i]
		s, err := follow.NewHTTPBlocks(e.URL, l.HTTP, l.Settings.Blocks, l.Settings.MaxAnswer)
		if err != nil {
			return nil, nil, nil, err
		}
		sources = append(sources, s)
		if l.Settings.MaxStatus > 0 {
			tip, err := follow.NewHTTPTip(e.URL, l.HTTP, l.Settings.MaxStatus)
			if err != nil {
				return nil, nil, nil, err
			}
			tips = append(tips, tip)
		}
		endpoints = append(endpoints, gate.Entry{Name: e.URL, Anchor: e.Anchor, Endpoint: gate.NewHTTP(e.URL, l.fresh)})
	}
	return sources, tips, endpoints, nil
}

func (l *Live) rebuild() error {
	r := l.build()
	if r.Same(l.roster.Load()) {
		return nil
	}
	sources, tips, endpoints, err := l.links(&r)
	if err != nil {
		return err
	}
	if err := l.Pinned.SetSources(sources, tips); err != nil {
		return err
	}
	l.Gate.SetEndpoints(endpoints)
	l.roster.Store(&r)
	l.Settings.Log.Info("the anchors changed", "anchors", r.URLs())
	if l.onRoster != nil {
		l.onRoster(&r)
	}
	return nil
}

func (l *Live) Reroster(trusted bool) error {
	h := l.Ledger.Height()
	if h == l.rostered && trusted == l.unpinned {
		return nil
	}
	if err := l.publish(trusted); err != nil {
		return fmt.Errorf("anchor keys: %w", err)
	}
	if err := l.rebuild(); err != nil {
		return fmt.Errorf("anchors: %w", err)
	}
	l.rostered, l.unpinned = h, trusted
	return nil
}

func (l *Live) Refresh() error {
	st, _ := l.Pinned.Standing()
	return l.Reroster(st == follow.Trusted)
}

func (l *Live) NoteTimed(timed bool) bool {
	if timed && !l.timed {
		l.HTTP.CloseIdleConnections()
	}
	l.timed = timed
	return timed
}

func (l *Live) Sets(height uint64) ([]fresh.Signer, bool) {
	anchors, ok := l.Ledger.AnchorsAfter(height)
	if !ok {
		return nil, false
	}
	return anchortls.Signers(l.Ledger.State(), anchors)
}

func (l *Live) Check(height uint64, hash [32]byte) (fresh.Head, error) {
	ctx, cancel := context.WithTimeout(l.Settings.Ctx, l.Settings.Check)
	defer cancel()
	h, err := l.Pinned.Head(ctx, height, hash)
	l.noteUpgrade(err)
	return h, err
}

func (l *Live) noteUpgrade(err error) {
	if errors.Is(err, follow.ErrPending) && errors.Is(err, follow.ErrUpgrade) && !l.upgrade.Swap(true) && l.Settings.Log != nil {
		l.Settings.Log.Error("the blocks below the trusted block run rules this release does not implement; install a newer writ", "err", err)
	}
}

func (l *Live) NeedsUpdate() bool {
	st, _ := l.Pinned.Standing()
	return st == follow.Pending && l.upgrade.Load()
}
