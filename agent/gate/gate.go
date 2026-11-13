package gate

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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

const (
	maxAnswer = 1 << 18
	maxTime   = 1 << 62
)

type Endpoint interface {
	Ask(ctx context.Context, req []byte) ([]byte, error)
}

type Clock interface {
	Seconds() (uint64, error)
	Boot() (fresh.BootID, error)
}

type Config struct {
	ChainID  []byte
	Rule     fresh.RuleParams
	Timeout  time.Duration
	SavePath string
	Trusted  uint64
}

type Sets func(height uint64) ([]fresh.Signer, bool)

type Gate struct {
	cfg         Config
	rule        *fresh.Rule
	endpoints   []Endpoint
	check       fresh.HeaderCheck
	sets        Sets
	clock       Clock
	wall        func() time.Time
	mu          sync.Mutex
	rounds      sync.Mutex
	failedAt    uint64
	failedClock uint64
	damaged     bool
	lastRound   time.Time
	lastPass    bool
	provisional uint64
}

func New(cfg Config, endpoints []Endpoint, check fresh.HeaderCheck, sets Sets, clock Clock, wall func() time.Time) (*Gate, error) {
	if len(cfg.ChainID) == 0 || cfg.Timeout <= 0 || cfg.SavePath == "" || len(endpoints) == 0 || sets == nil {
		return nil, ErrConfig
	}
	saved, err := load(cfg.SavePath)
	damaged := errors.Is(err, fresh.ErrState)
	if err != nil && !damaged {
		return nil, err
	}
	if saved.Grant.OK && saved.Grant.Height < cfg.Trusted {
		saved.Grant = fresh.Grant{}
	}
	rule, err := fresh.NewRule(cfg.Rule, saved)
	if err != nil {
		return nil, err
	}
	return &Gate{cfg: cfg, rule: rule, endpoints: endpoints, check: check, sets: sets, clock: clock, wall: wall, damaged: damaged}, nil
}

func (g *Gate) Damaged() bool { return g.damaged }

func load(path string) (fresh.RuleState, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return fresh.RuleState{}, nil
	}
	if err != nil {
		return fresh.RuleState{}, err
	}
	return fresh.DecodeRuleState(b)
}

func save(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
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
	clock, err1 := g.clock.Seconds()
	boot, err2 := g.clock.Boot()
	g.mu.Lock()
	defer g.mu.Unlock()
	floor := max(g.provisional, g.rule.State().Grant.Time)
	if err1 != nil || err2 != nil {
		return time.Unix(int64(floor), 0)
	}
	return time.Unix(int64(max(g.rule.Now(clock, boot, floor), 0)), 0)
}

func (g *Gate) Fresh() bool {
	clock, err1 := g.clock.Seconds()
	boot, err2 := g.clock.Boot()
	g.mu.Lock()
	defer g.mu.Unlock()
	return err1 == nil && err2 == nil && g.rule.Fresh(clock, boot)
}

func (g *Gate) Granted() uint64 {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rule.State().Grant.Time
}

func (g *Gate) Human() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rule.Human()
}

func (g *Gate) Left() time.Duration {
	clock, err1 := g.clock.Seconds()
	boot, err2 := g.clock.Boot()
	g.mu.Lock()
	defer g.mu.Unlock()
	if err1 != nil || err2 != nil {
		return 0
	}
	return time.Duration(g.rule.Left(clock, boot)) * time.Second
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
	retry := uint64(2 * g.cfg.Timeout / time.Second)
	return err != nil || g.rule.Scheduled(clock) || g.rule.Failed() && (applied > g.failedAt || clock >= g.failedClock+max(retry, 1))
}

func weightsOf(anchors []fresh.Anchor) []fresh.Weight {
	w := make([]fresh.Weight, len(anchors))
	for i := range anchors {
		w[i] = fresh.Weight{Anchor: anchors[i].ID, Power: 1}
	}
	return w
}

func newer(h, than *fresh.Heard) bool {
	return than == nil || h.Height > than.Height || h.Height == than.Height && h.Time > than.Time
}

func (g *Gate) Round(ctx context.Context, anchors []fresh.Anchor, height func() uint64) (bool, error) {
	g.rounds.Lock()
	defer g.rounds.Unlock()
	boot, err := g.clock.Boot()
	if err != nil {
		return false, err
	}
	start, err := g.clock.Seconds()
	if err != nil {
		return false, err
	}
	order, err := shuffled(len(g.endpoints))
	if err != nil {
		return false, err
	}
	weights := weightsOf(anchors)
	g.mu.Lock()
	state := g.rule.State()
	before := state.Append(nil)
	g.mu.Unlock()
	var newest *fresh.Heard
	for _, i := range order {
		h, a, ok := g.ask(ctx, g.endpoints[i], anchors)
		if !ok || height() < h.Height {
			continue
		}
		g.mu.Lock()
		counted := g.rule.Answer(h, boot, a.Clock)
		covered := g.rule.Covered(h.Clock, weights)
		g.mu.Unlock()
		if counted && newer(h, newest) {
			newest = h
		}
		if covered && newest != nil {
			break
		}
	}
	if newest != nil && height() < newest.Height {
		newest = nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	passed := g.rule.Round(start, boot, weights, newest)
	g.lastRound, g.lastPass = g.wall(), passed
	if g.rule.Failed() {
		g.failedAt, g.failedClock = height(), start
	}
	after := g.rule.State()
	if b := after.Append(nil); !bytes.Equal(b, before) {
		if err := save(g.cfg.SavePath, b); err != nil {
			return passed, err
		}
	}
	return passed, nil
}

func shuffled(n int) ([]int, error) {
	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	for i := n - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return nil, err
		}
		k := int(j.Int64())
		order[i], order[k] = order[k], order[i]
	}
	return order, nil
}

func (g *Gate) ask(ctx context.Context, e Endpoint, anchors []fresh.Anchor) (*fresh.Heard, *fresh.Answer, bool) {
	var nonce fresh.Nonce
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, false
	}
	clock, err := g.clock.Seconds()
	if err != nil {
		return nil, nil, false
	}
	actx, cancel := context.WithTimeout(ctx, g.cfg.Timeout)
	b, err := e.Ask(actx, fresh.AppendPulseRequest(nil, &nonce))
	cancel()
	if err != nil {
		return nil, nil, false
	}
	a, err := fresh.DecodeAnswer(b)
	if err != nil {
		return nil, nil, false
	}
	j := slices.IndexFunc(anchors, func(x fresh.Anchor) bool { return x.ID == a.Anchor })
	if j < 0 || !fresh.VerifyAnswer(g.cfg.ChainID, &nonce, &a, &anchors[j].Key) {
		return nil, nil, false
	}
	if a.Pulse.Height < 1 {
		return nil, nil, false
	}
	known, ok := g.sets(a.Pulse.Height - 1)
	if !ok {
		return nil, nil, false
	}
	t0, ok := fresh.PulseTime(g.cfg.ChainID, &a.Pulse, known)
	if !ok || t0 > maxTime {
		return nil, nil, false
	}
	g.mu.Lock()
	g.provisional = t0
	g.mu.Unlock()
	head, err := g.check(a.Pulse.Height, a.Pulse.Hash)
	g.mu.Lock()
	g.provisional = 0
	g.mu.Unlock()
	if err != nil || head.Height != a.Pulse.Height {
		return nil, nil, false
	}
	set, ok := g.sets(a.Pulse.Height - 1)
	if !ok {
		return nil, nil, false
	}
	t, ok := fresh.PulseTime(g.cfg.ChainID, &a.Pulse, set)
	if !ok {
		return nil, nil, false
	}
	return &fresh.Heard{Anchor: a.Anchor, Height: head.Height, HeadTime: head.Time, Time: t, Clock: clock}, &a, true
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
