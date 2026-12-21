package clichain

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/authz"
	"github.com/crn4/writ/cli"
	"github.com/crn4/writ/follow"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/ledger"
	"github.com/crn4/writ/roster"
)

type Chain struct {
	Light config.Light
	Now   func() time.Time
}

func New() *Chain {
	return &Chain{Light: config.Default().Light, Now: time.Now}
}

func client(k *cli.Link) *http.Client {
	return anchortls.NewClient(k.TLS, anchortls.Options{})
}

func (c *Chain) Root(ctx context.Context, l *ledger.Ledger, k *cli.Link) (cli.Head, error) {
	height := int64(l.Height()) + 1
	hc := client(k)
	var errs []error
	below := 0
	for _, u := range rosterOf(l, k.RPC) {
		b, err := follow.NewHTTPBlocks(u, hc, k.Timeout, k.MaxAnswer)
		if err != nil {
			return cli.Head{}, err
		}
		p, err := b.Through(ctx, height-1, height)
		if err == nil && (p.Last != height || len(p.Blocks) != 1) {
			err = follow.ErrSource
		}
		if err == nil {
			d := &p.Blocks[0]
			err = follow.RootBlock(l, &d.Header, &d.Commit, c.Now(), k.TrustPeriod, time.Duration(c.Light.ClockDrift))
			if err == nil {
				hash, ok := d.Header.Hash()
				if !ok {
					return cli.Head{}, follow.ErrSource
				}
				return cli.Head{Height: uint64(height), Hash: hash, Time: uint64(d.Header.Time.Seconds)}, nil
			}
		}
		switch {
		case errors.Is(err, follow.ErrOld):
			return cli.Head{}, fmt.Errorf("%w; set one with writ chain trust HEIGHT:HASH", err)
		case errors.Is(err, follow.ErrDiverged):
			return cli.Head{}, err
		}
		if errors.Is(err, follow.ErrBelowBase) {
			below++
		}
		errs = append(errs, fmt.Errorf("%s: %w", u, err))
	}
	if below > 0 && below == len(errs) {
		return cli.Head{}, classify(fmt.Errorf("block %d: %w", height, errors.Join(errs...)))
	}
	return cli.Head{}, c.aged(l, fmt.Errorf("%w: block %d: %w", cli.ErrUnreachable, height, errors.Join(errs...)))
}

func (c *Chain) aged(l *ledger.Ledger, err error) error {
	if !errors.Is(err, cli.ErrUnreachable) || c.Now().Unix()-int64(l.Time()) <= int64(authz.AnchorTenure) {
		return err
	}
	return fmt.Errorf("%w; the home's state is from %s, older than an anchor's tenure, and its anchors may all be gone: move chain/ aside, run writ chain init -genesis FILE -rpc URLS -trust HEIGHT:HASH with current anchors, which starts from their snapshot", err, time.Unix(int64(l.Time()), 0).UTC().Format(time.DateTime))
}

func links(hc *http.Client, k *cli.Link, urls []string, maxStatus int64) ([]follow.Through, []follow.Tip, error) {
	sources := make([]follow.Through, 0, len(urls))
	tips := make([]follow.Tip, 0, len(urls))
	for _, u := range urls {
		s, err := follow.NewHTTPBlocks(u, hc, k.Timeout, k.MaxAnswer)
		if err != nil {
			return nil, nil, err
		}
		t, err := follow.NewHTTPTip(u, hc, maxStatus)
		if err != nil {
			return nil, nil, err
		}
		sources, tips = append(sources, s), append(tips, t)
	}
	return sources, tips, nil
}

type following struct {
	l         *ledger.Ledger
	k         *cli.Link
	hc        *http.Client
	p         *follow.Pinned
	urls      []string
	maxStatus int64
}

func (f *following) moved() {
	keys(f.l, f.k)
	next := rosterOf(f.l, f.k.RPC)
	if slices.Equal(next, f.urls) {
		return
	}
	if s, t, err := links(f.hc, f.k, next, f.maxStatus); err == nil && f.p.SetSources(s, t) == nil {
		f.urls = next
	}
}

func keys(l *ledger.Ledger, k *cli.Link) {
	if k.Keys != nil {
		k.Keys(l.State())
	}
}

func rosterOf(l *ledger.Ledger, rpc []string) []string { return roster.URLs(l.State(), rpc) }

func (c *Chain) Boot(ctx context.Context, dir string, g *genesis.Genesis, k *cli.Link) (uint64, error) {
	hc := anchortls.NewClient(k.TLS, anchortls.Options{})
	defer hc.CloseIdleConnections()
	sources := make([]follow.SnapshotSource, 0, len(k.RPC))
	for _, u := range k.RPC {
		b, err := follow.NewHTTPBlocks(u, hc, k.Timeout, k.MaxAnswer)
		if err != nil {
			return 0, fmt.Errorf("%w: %w", cli.ErrBootFailed, err)
		}
		sources = append(sources, b)
	}
	b := follow.Boot{Dir: dir, Genesis: g, Root: follow.Trust{Height: int64(k.TrustHeight), Hash: k.TrustHash}, Sources: sources, Now: c.Now,
		Trust: k.TrustPeriod, Drift: time.Duration(c.Light.ClockDrift), Max: k.MaxSnapshot, Threads: min(4, runtime.GOMAXPROCS(0)), Round: k.SnapshotFor}
	_, lerr := os.Lstat(dir)
	absent := errors.Is(lerr, fs.ErrNotExist)
	h, err := b.Run(ctx)
	if errors.Is(err, follow.ErrTried) {
		h, err = b.Run(ctx)
	}
	return booted(h, unbuilt(dir, absent, err))
}

func unbuilt(dir string, absent bool, err error) error {
	if err == nil || !absent || !errors.Is(err, follow.ErrInstall) || errors.Is(err, ledger.ErrExists) {
		return err
	}
	if _, lerr := os.Lstat(dir); lerr != nil {
		return err
	}
	return errors.Join(err, os.RemoveAll(dir))
}

func booted(h uint64, err error) (uint64, error) {
	if err != nil && follow.Fatal(err) {
		return 0, fmt.Errorf("%w: %w", cli.ErrBootRefused, err)
	}
	if errors.Is(err, follow.ErrBusy) {
		return 0, fmt.Errorf("%w: %w", cli.ErrBootBusy, err)
	}
	if err == nil {
		return h, nil
	}
	if errors.Is(err, follow.ErrNoSnapshot) || errors.Is(err, follow.ErrLarge) {
		return 0, fmt.Errorf("%w: %w", cli.ErrBootNoSnapshot, err)
	}
	return 0, fmt.Errorf("%w: %w%s", cli.ErrBootFailed, err, bootHint(err))
}

func bootHint(err error) string {
	switch {
	case errors.Is(err, follow.ErrAnotherRoot):
		return "; an anchor gave another block at the trusted height: check -trust against the verified head writ chain sync prints in another home"
	case errors.Is(err, follow.ErrAhead):
		return "; a block is ahead of this computer's clock: check the clock"
	case follow.SourceFault(err):
		return "; run it again when the anchors answer"
	}
	return ""
}

func (c *Chain) Follow(ctx context.Context, l *ledger.Ledger, k *cli.Link, need uint64) (cli.Head, error) {
	lc := c.Light
	hc := client(k)
	defer hc.CloseIdleConnections()
	urls := rosterOf(l, k.RPC)
	sources, tips, err := links(hc, k, urls, lc.MaxStatus)
	if err != nil {
		return cli.Head{}, err
	}
	if need > 1<<62 {
		return cli.Head{}, follow.ErrBlock
	}
	root := follow.Trust{Height: int64(k.TrustHeight), Hash: k.TrustHash}
	saved, err := follow.LoadSaved(k.Head)
	var have *follow.Saved
	switch {
	case err == nil:
		have = &saved
	case errors.Is(err, fs.ErrNotExist):
		saved = follow.Saved{Root: root}
	case errors.Is(err, follow.ErrSaved):
		saved, have = follow.Saved{}, &follow.Saved{}
	default:
		return cli.Head{}, err
	}
	if err := follow.Bound(l, root, have); err != nil {
		return cli.Head{}, fmt.Errorf("%w (the home is at block %d): set a later one with writ chain trust HEIGHT:HASH, or remove chain/ and run writ chain init", err, l.Height())
	}
	p, err := follow.NewPinned(l, root, sources, c.Now, k.TrustPeriod, time.Duration(lc.ClockDrift))
	if err != nil {
		return cli.Head{}, err
	}
	if err := p.SetSources(sources, tips); err != nil {
		return cli.Head{}, err
	}
	f := &following{l: l, k: k, hc: hc, p: p, urls: urls, maxStatus: lc.MaxStatus}
	p.SetMoved(f.moved)
	p.SetWitness(time.Duration(lc.HeadTimeout))
	if saved.Root == root {
		p.Resume(saved.Head)
	}
	keys(l, k)
	top, err := p.Until(ctx, int64(need), k.Timeout, k.Poll, time.Duration(lc.HeadTimeout))
	if err != nil {
		return cli.Head{}, c.aged(l, classify(err))
	}
	if next := p.Saved(saved); next != saved {
		if err := follow.SaveSaved(k.Head, next); err != nil {
			return cli.Head{}, err
		}
	}
	return cli.Head{Height: uint64(top.Height), Hash: top.Hash, Time: l.Time()}, nil
}

func classify(err error) error {
	switch {
	case errors.Is(err, follow.ErrOld), errors.Is(err, follow.ErrExpired):
		return fmt.Errorf("%w; set a recent trusted block with writ chain trust HEIGHT:HASH", err)
	case errors.Is(err, follow.ErrBelowBase):
		return fmt.Errorf("%w: move chain/ aside and run writ chain init -genesis FILE -rpc URLS -trust HEIGHT:HASH with a block another home's writ chain sync verified, which starts from the anchors' snapshot; if an anchor that keeps every block did not answer, run the command again later first", err)
	case follow.Fatal(err):
		return err
	}
	return fmt.Errorf("%w: %w", cli.ErrUnreachable, err)
}
