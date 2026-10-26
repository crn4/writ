package anchor

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cometbft/cometbft/types"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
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
	MaxAgeSeconds     int64 `json:"max_age_seconds"`
	PublishIntervalMS int64 `json:"publish_interval_ms"`
	QueryIntervalMS   int64 `json:"query_interval_ms"`
	MaxTargets        int   `json:"max_targets"`
}

func DefaultEndpointConfig() EndpointConfig {
	return EndpointConfig{MaxAgeSeconds: 600, PublishIntervalMS: 10_000, QueryIntervalMS: 1_000, MaxTargets: 256}
}

func (c *EndpointConfig) Validate() error {
	if c.MaxAgeSeconds < 1 || c.PublishIntervalMS < 0 || c.QueryIntervalMS < 0 || c.MaxTargets < 1 || c.MaxTargets > 1<<16 {
		return ErrConfig
	}
	return nil
}

type nodeID struct {
	id   op.KeyID
	node state.FID
	key  sig.PublicKey
}

type directory struct {
	chain *fold.Chain
	tb    *access.Table
	ids   []nodeID
}

func (d *directory) node(id *op.KeyID) (*nodeID, bool) {
	i, ok := slices.BinarySearchFunc(d.ids, id, func(e nodeID, id *op.KeyID) int { return bytes.Compare(e.id[:], id[:]) })
	if !ok {
		return nil, false
	}
	return &d.ids[i], true
}

func buildDirectory(s *state.State, c *fold.Chain, old *directory) *directory {
	tb := c.Table()
	if old != nil && old.chain == c && old.tb.Generation() == tb.Generation() {
		return &directory{chain: c, tb: tb, ids: old.ids}
	}
	var ids []nodeID
	for i := range s.Facts() {
		f := state.FID(i)
		if s.Fact(f).Kind != state.FactNode || !tb.InForce(f) {
			continue
		}
		k := s.Key(s.Node(f).Key)
		if pk, err := sig.ParsePublicKey(k.Alg, k.Raw()); err == nil {
			ids = append(ids, nodeID{k.ID, f, pk})
		}
	}
	slices.SortFunc(ids, func(a, b nodeID) int { return bytes.Compare(a.id[:], b.id[:]) })
	return &directory{chain: c, tb: tb, ids: ids}
}

type heads interface {
	Height() int64
	LoadBlockMeta(height int64) *types.BlockMeta
}

type slot struct {
	seq       uint64
	height    uint64
	hash      [32]byte
	record    []byte
	published time.Time
	queried   time.Time
}

type endpoints struct {
	chainID []byte
	cfg     EndpointConfig
	blocks  heads
	view    *atomic.Pointer[directory]
	now     func() time.Time
	mu      sync.Mutex
	slots   []slot
}

func newEndpoints(chainID string, cfg EndpointConfig, blocks heads, view *atomic.Pointer[directory]) *endpoints {
	return &endpoints{chainID: []byte(chainID), cfg: cfg, blocks: blocks, view: view, now: time.Now}
}

func (e *endpoints) recent(height uint64, hash *[32]byte) bool {
	top := e.blocks.Height()
	if height > uint64(top) {
		return false
	}
	head, at := e.blocks.LoadBlockMeta(top), e.blocks.LoadBlockMeta(int64(height))
	if head == nil || at == nil || !bytes.Equal(at.BlockID.Hash, hash[:]) {
		return false
	}
	return head.Header.Time.Sub(at.Header.Time) <= time.Duration(e.cfg.MaxAgeSeconds)*time.Second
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
	n, ok := d.node(&id)
	if !ok {
		return ErrNotInForce
	}
	if !e.recent(r.Height, &r.HeaderHash) {
		return ErrStale
	}
	now := e.now()
	if err := e.admit(n.node, r.Seq, now); err != nil {
		return err
	}
	if !r.Verify(&n.key, e.chainID, nil) {
		return ErrSignature
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.admitLocked(n.node, r.Seq, now); err != nil {
		return err
	}
	s := e.slot(n.node)
	s.seq, s.height, s.hash, s.record, s.published = r.Seq, r.Height, r.HeaderHash, bytes.Clone(b), now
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
	n, ok := d.node(&id)
	if !ok {
		return nil, ErrNotInForce
	}
	from := n.node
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
	if !q.Verify(&n.key, e.chainID, nil) {
		return nil, ErrSignature
	}
	targets := make([]state.FID, 0, len(q.Targets))
	for i := range q.Targets {
		if t, ok := d.node(&q.Targets[i]); ok && d.tb.Linked(from, t.node) {
			targets = append(targets, t.node)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.asked(from, now) {
		return nil, ErrRate
	}
	e.slot(from).queried = now
	var out []byte
	count := 0
	for _, f := range targets {
		if int(f) < len(e.slots) && e.slots[f].record != nil && e.recent(e.slots[f].height, &e.slots[f].hash) {
			out = append(out, e.slots[f].record...)
			count++
		}
	}
	return append(codec.AppendArray(make([]byte, 0, len(out)+9), uint64(count)), out...), nil
}

func (e *endpoints) serve(w http.ResponseWriter, req *http.Request, query bool) {
	limit := int64(maxRecord)
	if query {
		limit += int64(e.cfg.MaxTargets) * (op.KeyIDSize + 2)
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	var res []byte
	if query {
		res, err = e.query(body)
	} else {
		err = e.publish(body)
	}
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
