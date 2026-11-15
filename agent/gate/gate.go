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
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/crn4/writ/anchortls"
	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/internal/osfile"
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

type HTTPStatus int

func (s HTTPStatus) Error() string { return "gate: the anchor answered " + strconv.Itoa(int(s)) }

type Code uint8

const (
	CodeNone Code = iota
	CodeOK
	CodeUnreachable
	CodeHTTP
	CodeInvalid
	CodeAhead
	CodeStale
)

var codeNames = [...]string{"", "", "unreachable", "http", "invalid", "ahead", "stale"}

func (c Code) String() string {
	if int(c) < len(codeNames) {
		return codeNames[c]
	}
	return "unknown"
}

type Try struct {
	At     int64
	OK     int64
	Code   Code
	Status uint16
	Fails  uint32
}

func (t Try) Reason() string {
	if t.Code == CodeHTTP {
		return "http " + strconv.Itoa(int(t.Status))
	}
	return t.Code.String()
}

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
	tries       []Try
	failed      []bool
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
	return &Gate{cfg: cfg, rule: rule, endpoints: endpoints, check: check, sets: sets, clock: clock, wall: wall, damaged: damaged, tries: make([]Try, len(endpoints)), failed: make([]bool, len(endpoints))}, nil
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
	return osfile.WriteAtomic(path, b, 0o600)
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

func (g *Gate) Timed() bool {
	boot, err := g.clock.Boot()
	g.mu.Lock()
	defer g.mu.Unlock()
	return err == nil && g.rule.Granted(boot)
}

func (g *Gate) LastRound() (time.Time, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastRound, g.lastPass
}

func (g *Gate) Tries(dst []Try) []Try {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append(dst[:0], g.tries...)
}

func (g *Gate) record(i int, code Code, status uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := &g.tries[i]
	t.At, t.Code, t.Status = g.wall().Unix(), code, status
	switch code {
	case CodeOK:
		t.OK, t.Fails = t.At, 0
	case CodeAhead:
	default:
		g.failed[i] = true
	}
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
	clear(g.failed)
	var newest *fresh.Heard
	online := false
	for _, i := range order {
		h, a, ok := g.ask(ctx, i, anchors)
		if !ok {
			continue
		}
		if height() < h.Height {
			g.record(i, CodeAhead, 0)
			continue
		}
		g.mu.Lock()
		counted := g.rule.Answer(h, boot, a.Clock)
		covered := g.rule.Covered(h.Clock, weights)
		g.mu.Unlock()
		if counted {
			online = true
			g.record(i, CodeOK, 0)
		} else {
			g.record(i, CodeStale, 0)
		}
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
	if online {
		for i, f := range g.failed {
			if f {
				g.tries[i].Fails++
			}
		}
	}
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
	if !passed && g.rule.Human() {
		return passed, fresh.ErrTrust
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

func (g *Gate) ask(ctx context.Context, i int, anchors []fresh.Anchor) (*fresh.Heard, *fresh.Answer, bool) {
	h, a, code, status := g.try(ctx, g.endpoints[i], anchors)
	if code == CodeOK {
		return h, a, true
	}
	if code != CodeNone && ctx.Err() == nil {
		g.record(i, code, status)
	}
	return nil, nil, false
}

func (g *Gate) try(ctx context.Context, e Endpoint, anchors []fresh.Anchor) (*fresh.Heard, *fresh.Answer, Code, uint16) {
	var nonce fresh.Nonce
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, CodeNone, 0
	}
	clock, err := g.clock.Seconds()
	if err != nil {
		return nil, nil, CodeNone, 0
	}
	actx, cancel := context.WithTimeout(ctx, g.cfg.Timeout)
	b, err := e.Ask(actx, fresh.AppendPulseRequest(nil, &nonce))
	cancel()
	if err != nil {
		var st HTTPStatus
		if errors.As(err, &st) {
			return nil, nil, CodeHTTP, uint16(min(max(int(st), 0), 999))
		}
		return nil, nil, CodeUnreachable, 0
	}
	a, err := fresh.DecodeAnswer(b)
	if err != nil {
		return nil, nil, CodeInvalid, 0
	}
	j := slices.IndexFunc(anchors, func(x fresh.Anchor) bool { return x.ID == a.Anchor })
	if j < 0 || !fresh.VerifyAnswer(g.cfg.ChainID, &nonce, &a, &anchors[j].Key) || a.Pulse.Height < 1 {
		return nil, nil, CodeInvalid, 0
	}
	known, ok := g.sets(a.Pulse.Height - 1)
	if !ok {
		return nil, nil, CodeStale, 0
	}
	t0, ok := fresh.PulseTime(g.cfg.ChainID, &a.Pulse, known)
	if !ok || t0 > maxTime {
		return nil, nil, CodeInvalid, 0
	}
	g.mu.Lock()
	g.provisional = t0
	g.mu.Unlock()
	head, err := g.check(a.Pulse.Height, a.Pulse.Hash)
	g.mu.Lock()
	g.provisional = 0
	g.mu.Unlock()
	if err != nil || head.Height != a.Pulse.Height {
		return nil, nil, CodeInvalid, 0
	}
	set, ok := g.sets(a.Pulse.Height - 1)
	if !ok {
		return nil, nil, CodeStale, 0
	}
	t, ok := fresh.PulseTime(g.cfg.ChainID, &a.Pulse, set)
	if !ok {
		return nil, nil, CodeInvalid, 0
	}
	return &fresh.Heard{Anchor: a.Anchor, Height: head.Height, HeadTime: head.Time, Time: t, Clock: clock}, &a, CodeOK, 0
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
		return nil, HTTPStatus(res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, maxAnswer))
}
