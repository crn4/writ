package gate

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/state"
)

var (
	ErrConfig = errors.New("gate: invalid config")
	ErrKey    = errors.New("gate: an anchor's freshness key does not parse")
)

const maxAnswer = 1 << 10

type Endpoint interface {
	Ask(ctx context.Context, req []byte) ([]byte, error)
}

type Clock interface {
	Seconds() (uint64, error)
	Boot() (fresh.BootID, error)
}

type Config struct {
	ChainID  []byte
	Params   fresh.Params
	Timeout  time.Duration
	SavePath string
}

type Gate struct {
	cfg       Config
	node      *fresh.Node
	endpoints []Endpoint
	check     fresh.HeaderCheck
	clock     Clock
	wall      func() time.Time
	mu        sync.Mutex
	rounds    sync.Mutex
	failedAt  uint64
	dirty     bool
	damaged   bool
	lastRound time.Time
	lastPass  bool
}

func New(cfg Config, endpoints []Endpoint, check fresh.HeaderCheck, clock Clock, wall func() time.Time) (*Gate, error) {
	if len(cfg.ChainID) == 0 || cfg.Timeout <= 0 || cfg.SavePath == "" || len(endpoints) == 0 {
		return nil, ErrConfig
	}
	saved, err := load(cfg.SavePath)
	damaged := errors.Is(err, fresh.ErrSaved)
	if err != nil && !damaged {
		return nil, err
	}
	node, err := fresh.New(cfg.Params, saved)
	if err != nil {
		return nil, err
	}
	return &Gate{cfg: cfg, node: node, endpoints: endpoints, check: check, clock: clock, wall: wall, damaged: damaged}, nil
}

func (g *Gate) Damaged() bool { return g.damaged }

func load(path string) (fresh.Saved, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fresh.Saved{}, nil
	}
	if err != nil {
		return fresh.Saved{}, err
	}
	return fresh.DecodeSaved(b)
}

func save(path string, s fresh.Saved) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(s.Append(nil)); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func Anchors(s *state.State) ([]fresh.Anchor, error) {
	a, err := anchortls.Anchors(s)
	if err != nil {
		return nil, ErrKey
	}
	return a, nil
}

func (g *Gate) Now() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	saved := g.node.Saved()
	clock, err1 := g.clock.Seconds()
	boot, err2 := g.clock.Boot()
	wall := g.wall()
	if err1 == nil && err2 == nil && saved.OK && saved.Boot == boot && clock >= saved.Clock {
		projected := time.Unix(int64(saved.Head.Time+clock-saved.Clock), 0)
		if saved.Checked || wall.Before(projected) {
			return projected
		}
		return wall
	}
	if saved.OK && wall.Before(time.Unix(int64(saved.Head.Time), 0)) {
		return time.Unix(int64(saved.Head.Time), 0)
	}
	return wall
}

func (g *Gate) Fresh() bool {
	clock, err1 := g.clock.Seconds()
	boot, err2 := g.clock.Boot()
	g.mu.Lock()
	defer g.mu.Unlock()
	return err1 == nil && err2 == nil && g.node.Fresh(clock, boot) && !(g.dirty && !g.node.Saved().Checked)
}

func (g *Gate) Left() time.Duration {
	clock, err1 := g.clock.Seconds()
	boot, err2 := g.clock.Boot()
	g.mu.Lock()
	defer g.mu.Unlock()
	if err1 != nil || err2 != nil || g.dirty && !g.node.Saved().Checked {
		return 0
	}
	return time.Duration(g.node.Left(clock, boot)) * time.Second
}

func (g *Gate) LastRound() (time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastRound, g.lastPass
}

func (g *Gate) Due(applied uint64) bool {
	clock, err := g.clock.Seconds()
	g.mu.Lock()
	defer g.mu.Unlock()
	return err != nil || g.node.Scheduled(clock) || g.node.Failed() && applied > g.failedAt
}

func (g *Gate) Round(ctx context.Context, anchors []fresh.Anchor, height func() uint64) (bool, error) {
	g.rounds.Lock()
	defer g.rounds.Unlock()
	var nonce fresh.Nonce
	if _, err := rand.Read(nonce[:]); err != nil {
		return false, err
	}
	clock, err := g.clock.Seconds()
	if err != nil {
		return false, err
	}
	boot, err := g.clock.Boot()
	if err != nil {
		return false, err
	}
	wall := uint64(max(g.wall().Unix(), 0))
	resps := g.ask(ctx, fresh.AppendRequest(nil, &nonce))
	head, quorum := fresh.Collect(g.cfg.ChainID, &nonce, anchors, resps, g.check)
	applied := height()
	quorum = quorum && applied >= head.Height
	g.mu.Lock()
	defer g.mu.Unlock()
	before := g.node.Saved()
	passed := g.node.Round(head, quorum, clock, boot, wall)
	g.lastRound, g.lastPass = time.Unix(int64(wall), 0), passed
	if g.node.Failed() {
		g.failedAt = applied
	}
	if after := g.node.Saved(); after != before || g.dirty {
		if err := save(g.cfg.SavePath, after); err != nil {
			g.dirty = true
			return passed, err
		}
		g.dirty = false
	}
	return passed, nil
}

func (g *Gate) ask(ctx context.Context, req []byte) []fresh.Response {
	ctx, cancel := context.WithTimeout(ctx, g.cfg.Timeout)
	defer cancel()
	got := make([]*fresh.Response, len(g.endpoints))
	var wg sync.WaitGroup
	for i, e := range g.endpoints {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b, err := e.Ask(ctx, req)
			if err != nil {
				return
			}
			if r, err := fresh.DecodeResponse(b); err == nil {
				got[i] = &r
			}
		}()
	}
	wg.Wait()
	var out []fresh.Response
	for _, r := range got {
		if r != nil {
			out = append(out, *r)
		}
	}
	return out
}

type HTTP struct {
	url    string
	client *http.Client
}

func NewHTTP(url string, client *http.Client) *HTTP {
	return &HTTP{url: url, client: client}
}

func (h *HTTP) Ask(ctx context.Context, req []byte) ([]byte, error) {
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url+"/fresh", bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	r.Header.Set("Content-Type", "application/cbor")
	res, err := h.client.Do(r)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, errors.New("gate: " + res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxAnswer))
}
