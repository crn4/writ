package gate

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math"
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
	"github.com/crn4/writ/op"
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
	CodeTLS
	CodeLate
	CodeReference
)

var codeNames = [...]string{"", "", "unreachable", "http", "invalid", "ahead", "stale", "tls", "late", "reference"}

func (c Code) String() string {
	if int(c) < len(codeNames) {
		return codeNames[c]
	}
	return "unknown"
}

type Try struct {
	Name   string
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

type Entry struct {
	Name     string
	Anchor   op.KeyID
	Endpoint Endpoint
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
	Drift    time.Duration
	Log      *slog.Logger
	LogEvery time.Duration
}

type Sets func(height uint64) ([]fresh.Signer, bool)

type Gate struct {
	cfg         Config
	rule        *fresh.Rule
	endpoints   []Entry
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
	refresh     func() error
	tries       []Try
	told        bool
	toldAt      uint64
	unknown     bool
}

func New(cfg Config, endpoints []Entry, check fresh.HeaderCheck, sets Sets, clock Clock, wall func() time.Time) (*Gate, error) {
	if len(cfg.ChainID) == 0 || cfg.Timeout <= 0 || cfg.Drift <= 0 || cfg.SavePath == "" || len(endpoints) == 0 || sets == nil || cfg.Log != nil && cfg.LogEvery < time.Second {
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
	g := &Gate{cfg: cfg, rule: rule, check: check, sets: sets, clock: clock, wall: wall, damaged: damaged}
	g.SetEndpoints(endpoints)
	return g, nil
}

func (g *Gate) SetEndpoints(endpoints []Entry) {
	next := make([]Try, len(endpoints))
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := range endpoints {
		next[i].Name = endpoints[i].Name
		if j := slices.IndexFunc(g.tries, func(t Try) bool { return t.Name == endpoints[i].Name }); j >= 0 {
			next[i] = g.tries[j]
		}
	}
	g.endpoints, g.tries = slices.Clone(endpoints), next
}

func (g *Gate) SetRefresh(f func() error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refresh = f
}

func (g *Gate) Damaged() bool { return g.damaged }

func (g *Gate) Unknown() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.unknown
}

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

func (g *Gate) saved() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rule.State().Grant.OK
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

func (g *Gate) Live() bool {
	boot, err := g.clock.Boot()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.provisional != 0 || err == nil && g.rule.Granted(boot)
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

func (g *Gate) record(name string, code Code, status uint16) {
	g.mu.Lock()
	defer g.mu.Unlock()
	i := slices.IndexFunc(g.tries, func(t Try) bool { return t.Name == name })
	if i < 0 {
		return
	}
	t := &g.tries[i]
	t.At, t.Code, t.Status = g.wall().Unix(), code, status
	if code == CodeOK {
		t.OK, t.Fails = t.At, 0
	}
}

func failing(code Code) bool { return code != CodeOK && code != CodeNone && code != CodeLate }

func (g *Gate) late(asked, back uint64) bool {
	return back-asked >= uint64(fresh.Answered(g.cfg.Timeout)/time.Second)
}

func (g *Gate) failedLate(asked uint64) bool {
	back, err := g.clock.Seconds()
	return err == nil && g.late(asked, back)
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
	weights := weightsOf(anchors)
	g.mu.Lock()
	state := g.rule.State()
	before := state.Append(nil)
	eps := g.endpoints
	refresh := g.refresh
	g.mu.Unlock()
	order, err := shuffled(len(eps))
	if err != nil {
		return false, err
	}
	failed := make([]bool, len(eps))
	gone := make([]bool, len(eps))
	var newest *fresh.Heard
	var moved error
	online := false
	top := height()
	sum := outcome{firstAt: math.MaxInt}
	for k := 0; k < len(order); k++ {
		i := order[k]
		h, a, m := g.ask(ctx, &eps[i], anchors, height())
		if at := height(); at > top {
			top = at
			var next []Entry
			var err error
			anchors, next, err = g.raised(at, refresh, anchors)
			moved = errors.Join(moved, err)
			weights = weightsOf(anchors)
			if next != nil {
				var displaced []int
				eps, order, displaced, err = joined(eps, order[:k+1], order[k+1:], next)
				if err != nil {
					return false, err
				}
				failed = append(failed, make([]bool, len(eps)-len(failed))...)
				gone = append(gone, make([]bool, len(eps)-len(gone))...)
				for _, j := range displaced {
					gone[j] = true
				}
			}
			if m.code == CodeOK && !slices.ContainsFunc(anchors, func(x fresh.Anchor) bool { return x.ID == a.Anchor }) {
				m = miss{code: CodeStale, class: classNotCounted, err: errLeft}
				if !gone[i] {
					g.record(eps[i].Name, m.code, 0)
				}
			}
		}
		failed[i] = failing(m.code)
		if m.code != CodeOK {
			sum.add(i, eps[i].Name, m)
			continue
		}
		if height() < h.Height {
			g.record(eps[i].Name, CodeAhead, 0)
			sum.add(i, eps[i].Name, miss{code: CodeAhead, class: classAhead, err: errAhead})
			continue
		}
		g.mu.Lock()
		counted := g.rule.Answer(h, boot, a.Clock)
		covered := g.rule.Covered(h.Clock, weights)
		why := fresh.RefusedNone
		if !counted {
			why = g.rule.Refusal(h, boot, a.Clock)
		}
		g.mu.Unlock()
		if counted {
			online = true
			sum.asked, sum.answered, sum.counted = sum.asked+1, sum.answered+1, sum.counted+1
			g.record(eps[i].Name, CodeOK, 0)
		} else {
			m := refused(why)
			failed[i] = true
			sum.add(i, eps[i].Name, m)
			g.record(eps[i].Name, m.code, 0)
		}
		if counted && newer(h, newest) {
			newest = h
		}
		if covered && newest != nil {
			break
		}
	}
	passed, err := func() (bool, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		if online {
			for i, f := range failed {
				if j := slices.IndexFunc(g.tries, func(t Try) bool { return t.Name == eps[i].Name }); f && !gone[i] && j >= 0 {
					g.tries[j].Fails++
				}
			}
		}
		passed := g.rule.Round(start, boot, weights, newest)
		g.lastRound, g.lastPass = g.wall(), passed
		g.unknown = !passed && sum.answered > 0 && sum.unknown == sum.answered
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
	}()
	if ctx.Err() == nil {
		g.report(start, passed, &sum)
	}
	return passed, errors.Join(err, moved)
}

func (g *Gate) raised(at uint64, refresh func() error, anchors []fresh.Anchor) ([]fresh.Anchor, []Entry, error) {
	if set, ok := g.sets(at); ok {
		anchors = make([]fresh.Anchor, len(set))
		for i := range set {
			anchors[i] = set[i].Anchor
		}
	}
	if refresh == nil {
		return anchors, nil, nil
	}
	if err := refresh(); err != nil {
		return anchors, nil, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return anchors, g.endpoints, nil
}

func joined(eps []Entry, asked, left []int, next []Entry) ([]Entry, []int, []int, error) {
	eps = slices.Clone(eps)
	listed := func(e *Entry) int {
		return slices.IndexFunc(next, func(n Entry) bool { return n.Name == e.Name })
	}
	order := slices.Clone(asked)
	var displaced []int
	for _, i := range asked {
		if j := listed(&eps[i]); j >= 0 && replaced(&eps[i], &next[j]) {
			displaced = append(displaced, i)
		}
	}
	for _, i := range left {
		if j := listed(&eps[i]); j >= 0 && !replaced(&eps[i], &next[j]) {
			eps[i] = next[j]
			order = append(order, i)
		}
	}
	var added []Entry
	for _, n := range next {
		j := len(eps) - 1
		for j >= 0 && eps[j].Name != n.Name {
			j--
		}
		if j < 0 || replaced(&eps[j], &n) {
			added = append(added, n)
		}
	}
	more, err := shuffled(len(added))
	if err != nil {
		return nil, nil, nil, err
	}
	for _, j := range more {
		order = append(order, len(eps)+j)
	}
	return append(eps, added...), order, displaced, nil
}

func replaced(old, cur *Entry) bool { return old.Anchor != (op.KeyID{}) && old.Anchor != cur.Anchor }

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

func (g *Gate) ask(ctx context.Context, e *Entry, anchors []fresh.Anchor, applied uint64) (*fresh.Heard, *fresh.Answer, miss) {
	h, a, m := g.try(ctx, e, anchors, applied)
	if m.code == CodeOK {
		return h, a, m
	}
	if ctx.Err() != nil {
		return nil, nil, miss{}
	}
	if m.code != CodeNone {
		g.record(e.Name, m.code, m.status)
	}
	return nil, nil, m
}

func (g *Gate) try(ctx context.Context, e *Entry, anchors []fresh.Anchor, applied uint64) (*fresh.Heard, *fresh.Answer, miss) {
	var nonce fresh.Nonce
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, miss{class: classOther, err: err, unsent: true}
	}
	clock, err := g.clock.Seconds()
	if err != nil {
		return nil, nil, miss{class: classOther, err: err, unsent: true}
	}
	actx, cancel := context.WithTimeout(ctx, g.cfg.Timeout)
	b, err := e.Endpoint.Ask(actx, fresh.AppendPulseRequest(nil, &nonce))
	cancel()
	if err != nil {
		if g.failedLate(clock) {
			return nil, nil, miss{class: classNoAnswer, err: fmt.Errorf("%w: %w", errLateFailure, err)}
		}
		var st HTTPStatus
		if errors.As(err, &st) {
			return nil, nil, miss{code: CodeHTTP, status: uint16(min(max(int(st), 0), 999)), class: classHTTP, err: err}
		}
		if handshake(err) {
			return nil, nil, miss{code: CodeTLS, class: classTLS, err: err}
		}
		if errors.Is(err, anchortls.ErrTooLong) {
			return nil, nil, invalid(err)
		}
		return nil, nil, miss{code: CodeUnreachable, class: classNoAnswer, err: err}
	}
	back, err := g.clock.Seconds()
	if err != nil {
		return nil, nil, miss{class: classOther, err: err}
	}
	if g.late(clock, back) {
		return nil, nil, miss{code: CodeLate, class: classLate, err: errLate}
	}
	a, err := fresh.DecodeAnswer(b)
	if err != nil {
		return nil, nil, invalid(errDecode)
	}
	if e.Anchor != (op.KeyID{}) && a.Anchor != e.Anchor {
		return nil, nil, invalid(errOtherAnchor)
	}
	j := slices.IndexFunc(anchors, func(x fresh.Anchor) bool { return x.ID == a.Anchor })
	if j < 0 || !fresh.VerifyAnswer(g.cfg.ChainID, &nonce, &a, &anchors[j].Key) || a.Pulse.Height < 1 {
		return nil, nil, invalid(errSignature)
	}
	known, ok := g.sets(a.Pulse.Height - 1)
	if !ok {
		return nil, nil, miss{code: CodeStale, class: classBehind, err: errBehind}
	}
	t0, ok := fresh.PulseTime(g.cfg.ChainID, &a.Pulse, known)
	if !ok || t0 > maxTime {
		if a.Pulse.Height <= applied || !g.saved() {
			return nil, nil, invalid(errPulse)
		}
		t0 = 0
	}
	g.mu.Lock()
	g.provisional = t0
	g.mu.Unlock()
	head, err := g.check(a.Pulse.Height, a.Pulse.Hash)
	g.mu.Lock()
	g.provisional = 0
	g.mu.Unlock()
	if err != nil {
		return nil, nil, miss{code: CodeInvalid, class: classInvalid, err: headFailed(err)}
	}
	if head.Height != a.Pulse.Height {
		return nil, nil, invalid(errHead)
	}
	set, ok := g.sets(a.Pulse.Height - 1)
	if !ok {
		return nil, nil, miss{code: CodeStale, class: classBehind, err: errBehind}
	}
	t, ok := fresh.PulseTime(g.cfg.ChainID, &a.Pulse, set)
	if !ok || t > maxTime {
		return nil, nil, invalid(errPulse)
	}
	if head.Time > t+uint64(g.cfg.Drift/time.Second) {
		return nil, nil, invalid(errHeadLate)
	}
	return &fresh.Heard{Anchor: a.Anchor, Height: head.Height, HeadTime: head.Time, Time: t, Clock: clock}, &a, miss{code: CodeOK}
}

type HTTP struct {
	url    string
	client *http.Client
}

func NewHTTP(url string, client *http.Client) *HTTP {
	return &HTTP{url: url, client: client}
}

func (h *HTTP) Ask(ctx context.Context, req []byte) ([]byte, error) {
	b, code, err := anchortls.PostRead(ctx, h.client, h.url+"/fresh", "application/cbor", req, maxAnswer)
	if err == nil && code != http.StatusOK {
		return nil, HTTPStatus(code)
	}
	return b, err
}
