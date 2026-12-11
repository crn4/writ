package anchor

import (
	"bytes"
	"cmp"
	"errors"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/anchor/limit"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/nodes"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/state"
)

const maxRecord = 512

var (
	ErrNotInForce = errors.New("anchor: the node is not in force")
	ErrStale      = errors.New("anchor: the height is unknown or too old")
	ErrSignature  = errors.New("anchor: bad signature")
	ErrReplay     = errors.New("anchor: the sequence number does not grow")
	ErrRate       = errors.New("anchor: too frequent")
	ErrNoView     = errors.New("anchor: no state yet")
)

type EndpointConfig struct {
	MaxAgeSeconds     int64   `json:"max_age_seconds"`
	PublishIntervalMS int64   `json:"publish_interval_ms"`
	QueryIntervalMS   int64   `json:"query_interval_ms"`
	MaxTargets        int     `json:"max_targets"`
	MemberSourceRate  float64 `json:"member_source_rate"`
	MemberSourceBurst int     `json:"member_source_burst"`
	MemberBuckets     int     `json:"member_buckets"`
	MemberPoolRate    float64 `json:"member_pool_rate"`
	MemberPoolBurst   int     `json:"member_pool_burst"`
	MemberReplay      int     `json:"member_replay"`
}

func DefaultEndpointConfig() EndpointConfig {
	return EndpointConfig{MaxAgeSeconds: 600, PublishIntervalMS: 10_000, QueryIntervalMS: 1_000, MaxTargets: 256,
		MemberSourceRate: 2, MemberSourceBurst: 8, MemberBuckets: 4096, MemberPoolRate: 20, MemberPoolBurst: 40, MemberReplay: 65536}
}

func (c *EndpointConfig) Validate() error {
	if c.MaxAgeSeconds < 1 || c.PublishIntervalMS < 0 || c.QueryIntervalMS < 0 || c.MaxTargets < 1 || c.MaxTargets > 1<<16 ||
		!(c.MemberSourceRate >= 0.01) || c.MemberSourceRate > 1e6 || c.MemberSourceBurst < 1 || c.MemberBuckets < 1 || c.MemberBuckets > 1<<20 ||
		!(c.MemberPoolRate >= 0.01) || c.MemberPoolRate > 1e6 || c.MemberPoolBurst < 1 ||
		c.MemberReplay < 1 || c.MemberReplay > 1<<22 {
		return ErrConfig
	}
	return nil
}

type directory struct {
	chain   *fold.Chain
	signers []signer
	*nodes.Directory
}

func buildDirectory(s *state.State, c *fold.Chain, old *directory) *directory {
	tb := c.Table()
	var keys []signer
	var known *nodes.Directory
	if old != nil {
		keys, known = old.signers, old.Directory
	}
	if old != nil && old.chain == c && old.Table.Generation() == tb.Generation() {
		return &directory{chain: c, signers: signersOf(s, keys), Directory: old.With(tb)}
	}
	return &directory{chain: c, signers: signersOf(s, keys), Directory: nodes.Build(s, tb, known)}
}

type heads interface {
	Height() int64
	LoadBlockMeta(height int64) *types.BlockMeta
}

type slot struct {
	seq       uint64
	height    uint64
	record    []byte
	at        time.Time
	published time.Time
	queried   time.Time
	pool      int64
}

type endpoints struct {
	chainID  []byte
	cfg      EndpointConfig
	blocks   heads
	view     *atomic.Pointer[directory]
	now      func() time.Time
	start    time.Time
	sources  *sources
	poolRate rate
	mu       sync.Mutex
	slots    []slot
	replays  map[op.KeyID]replay
	movesMu  sync.Mutex
	moves    []move
	base     int64
	dropped  int64
}

type move struct {
	height int64
	at     time.Time
}

func newEndpoints(chainID string, cfg EndpointConfig, blocks heads, view *atomic.Pointer[directory]) *endpoints {
	return &endpoints{chainID: []byte(chainID), cfg: cfg, blocks: blocks, view: view, now: time.Now, start: time.Now(),
		sources: newSources(cfg.MemberSourceRate, cfg.MemberSourceBurst, cfg.MemberBuckets), poolRate: newRate(cfg.MemberPoolRate, cfg.MemberPoolBurst),
		replays: map[op.KeyID]replay{}}
}

func (e *endpoints) recent(height uint64, hash *[32]byte) bool {
	_, ok := e.blockTime(height, hash)
	return ok
}

func (e *endpoints) blockTime(height uint64, hash *[32]byte) (time.Time, bool) {
	top := e.blocks.Height()
	if height > uint64(top) {
		return time.Time{}, false
	}
	head, at := e.blocks.LoadBlockMeta(top), e.blocks.LoadBlockMeta(int64(height))
	if head == nil || at == nil || !bytes.Equal(at.BlockID.Hash, hash[:]) {
		return time.Time{}, false
	}
	return at.Header.Time, e.within(int64(height), at.Header.Time, top, head.Header.Time)
}

func (e *endpoints) within(height int64, at time.Time, top int64, head time.Time) bool {
	if height == top {
		return true
	}
	window := time.Duration(e.cfg.MaxAgeSeconds) * time.Second
	if replaced, known := e.replacedAt(height); known {
		return e.now().Sub(replaced) <= window
	}
	return head.Sub(at) <= window
}

func (e *endpoints) moved(syncing bool) {
	top, now := e.blocks.Height(), e.now()
	window := time.Duration(e.cfg.MaxAgeSeconds) * time.Second
	e.movesMu.Lock()
	defer e.movesMu.Unlock()
	if e.moves == nil || syncing {
		e.base, e.dropped = top, -1
		if e.moves == nil {
			e.moves = make([]move, 0, 8)
		}
		e.moves = e.moves[:0]
	}
	if n := len(e.moves); n == 0 && top > e.base || n > 0 && top > e.moves[n-1].height {
		e.moves = append(e.moves, move{height: top, at: now})
	}
	k := 0
	for k < len(e.moves) && now.Sub(e.moves[k].at) > window {
		e.dropped = e.moves[k].height
		k++
	}
	e.moves = append(e.moves[:0], e.moves[k:]...)
}

func (e *endpoints) replacedAt(height int64) (time.Time, bool) {
	e.movesMu.Lock()
	defer e.movesMu.Unlock()
	if e.moves == nil || height < e.base {
		return time.Time{}, false
	}
	if height < e.dropped {
		return time.Time{}, true
	}
	i, _ := slices.BinarySearchFunc(e.moves, height+1, func(m move, h int64) int { return cmp.Compare(m.height, h) })
	if i < len(e.moves) {
		return e.moves[i].at, true
	}
	return time.Time{}, false
}

func (e *endpoints) slot(f state.FID) *slot {
	if int(f) >= len(e.slots) {
		e.slots = append(e.slots, make([]slot, int(f)+1-len(e.slots))...)
	}
	return &e.slots[f]
}

func (e *endpoints) publish(b []byte) error {
	d := e.view.Load()
	if d == nil {
		return ErrNoView
	}
	r, err := endpoint.DecodeRecord(b)
	if err != nil {
		return err
	}
	id := r.Node.ID()
	n, ok := d.Lookup(&id)
	if !ok {
		return ErrNotInForce
	}
	at, ok := e.blockTime(r.Height, &r.HeaderHash)
	if !ok {
		return ErrStale
	}
	now := e.now()
	if err := e.admit(n.Fact, r.Seq, now); err != nil {
		return err
	}
	if !r.Verify(&n.Key, e.chainID, nil) {
		return ErrSignature
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.admitLocked(n.Fact, r.Seq, now); err != nil {
		return err
	}
	s := e.slot(n.Fact)
	s.seq, s.height, s.record, s.at, s.published = r.Seq, r.Height, bytes.Clone(b), at, now
	return nil
}

func (e *endpoints) admit(f state.FID, seq uint64, now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.admitLocked(f, seq, now)
}

func (e *endpoints) admitLocked(f state.FID, seq uint64, now time.Time) error {
	if int(f) >= len(e.slots) {
		return nil
	}
	s := &e.slots[f]
	if s.record != nil && seq <= s.seq {
		return ErrReplay
	}
	if !s.published.IsZero() && now.Sub(s.published) < time.Duration(e.cfg.PublishIntervalMS)*time.Millisecond {
		return ErrRate
	}
	return nil
}

func (e *endpoints) asked(f state.FID, now time.Time) bool {
	return int(f) < len(e.slots) && !e.slots[f].queried.IsZero() && now.Sub(e.slots[f].queried) < time.Duration(e.cfg.QueryIntervalMS)*time.Millisecond
}

func (e *endpoints) query(b []byte) ([]byte, error) {
	d := e.view.Load()
	if d == nil {
		return nil, ErrNoView
	}
	q, err := endpoint.DecodeQuery(b, e.cfg.MaxTargets)
	if err != nil {
		return nil, err
	}
	id := q.Node.ID()
	n, ok := d.Lookup(&id)
	if !ok {
		return nil, ErrNotInForce
	}
	from := n.Fact
	if !e.recent(q.Height, &q.HeaderHash) {
		return nil, ErrStale
	}
	now := e.now()
	e.mu.Lock()
	early := e.asked(from, now)
	e.mu.Unlock()
	if early {
		return nil, ErrRate
	}
	if !q.Verify(&n.Key, e.chainID, nil) {
		return nil, ErrSignature
	}
	targets := make([]state.FID, 0, len(q.Targets))
	for i := range q.Targets {
		if t, ok := d.Lookup(&q.Targets[i]); ok && d.Table.Linked(from, t.Fact) {
			targets = append(targets, t.Fact)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.asked(from, now) {
		return nil, ErrRate
	}
	e.slot(from).queried = now
	return e.answerLocked(targets), nil
}

func (c *EndpointConfig) bodyLimit(query bool) int64 {
	if query {
		return int64(maxRecord) + int64(c.MaxTargets)*(op.KeyIDSize+2)
	}
	return maxRecord
}

func (c *EndpointConfig) memberLimit() int64 { return int64(endpoint.MaxMemberQuery(c.MaxTargets)) }

func (e *endpoints) serve(w http.ResponseWriter, req *http.Request, query bool) {
	body, err := limit.Bytes(req, e.cfg.bodyLimit(query))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var res []byte
	if query {
		res, err = e.query(body)
	} else {
		err = e.publish(body)
	}
	e.reply(w, res, err)
}

func (e *endpoints) reply(w http.ResponseWriter, res []byte, err error) {
	switch {
	case err == nil:
		w.Header().Set("Content-Type", "application/cbor")
		w.Write(res)
	case errors.Is(err, endpoint.ErrWire):
		http.Error(w, "bad request", http.StatusBadRequest)
	case errors.Is(err, ErrRate):
		http.Error(w, err.Error(), http.StatusTooManyRequests)
	case errors.Is(err, ErrNoView):
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
	default:
		http.Error(w, err.Error(), http.StatusForbidden)
	}
}
