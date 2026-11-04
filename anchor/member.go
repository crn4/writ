package anchor

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"math"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/codec"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/endpoint"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var (
	ErrNotPool = errors.New("anchor: the delegation's pool is not a pool in force")
	ErrChain   = errors.New("anchor: the delegation is for another chain")
	ErrExpired = errors.New("anchor: the delegation is expired or longer than allowed")
)

type rate struct{ interval, tau int64 }

func newRate(perSecond float64, burst int) rate {
	iv := int64(float64(time.Second) / perSecond)
	return rate{interval: iv, tau: int64(max(burst-1, 0)) * iv}
}

func (r *rate) ready(tat *int64, now int64) bool {
	return max(*tat, now)-now <= r.tau
}

func (r *rate) take(tat *int64, now int64) bool {
	if !r.ready(tat, now) {
		return false
	}
	*tat = max(*tat, now) + r.interval
	return true
}

type gcra struct{ tat atomic.Int64 }

func (g *gcra) take(now int64, r *rate) bool {
	for {
		old := g.tat.Load()
		t := max(old, now)
		if t-now > r.tau {
			return false
		}
		if g.tat.CompareAndSwap(old, t+r.interval) {
			return true
		}
	}
}

type sources struct {
	spread  [32]byte
	rate    rate
	buckets []gcra
}

func newSources(perSecond float64, burst, n int) *sources {
	s := &sources{rate: newRate(perSecond, burst), buckets: make([]gcra, n)}
	rand.Read(s.spread[:])
	return s
}

func (s *sources) bucket(ip netip.Addr) *gcra {
	var in [32 + 1 + 6]byte
	copy(in[:], s.spread[:])
	ip = ip.Unmap()
	if ip.Is4() {
		v := ip.As4()
		in[32] = 4
		copy(in[33:], v[:])
	} else {
		v := ip.As16()
		in[32] = 6
		copy(in[33:], v[:6])
	}
	sum := sha256.Sum256(in[:])
	return &s.buckets[binary.LittleEndian.Uint64(sum[:])%uint64(len(s.buckets))]
}

func (s *sources) take(ip netip.Addr, now int64) bool {
	return s.bucket(ip).take(now, &s.rate)
}

func (e *endpoints) mono() int64 { return int64(e.now().Sub(e.start)) }

func (e *endpoints) headTime() (uint64, bool) {
	head := e.blocks.LoadBlockMeta(e.blocks.Height())
	if head == nil {
		return 0, false
	}
	return uint64(max(head.Header.Time.Unix(), 0)), true
}

func inWindow(t, notAfter uint64) bool {
	return t < notAfter && notAfter-t <= delegation.MaxLifetime
}

type replay struct {
	seq      uint64
	notAfter uint64
}

func (e *endpoints) replayedLocked(member *op.KeyID, seq uint64) bool {
	r, ok := e.replays[*member]
	return ok && seq <= r.seq
}

func (e *endpoints) rememberLocked(member *op.KeyID, seq, notAfter, now uint64) {
	if _, ok := e.replays[*member]; !ok && len(e.replays) >= e.cfg.MemberReplay {
		maps.DeleteFunc(e.replays, func(_ op.KeyID, r replay) bool { return r.notAfter <= now })
		if len(e.replays) >= e.cfg.MemberReplay {
			var first op.KeyID
			soonest := uint64(math.MaxUint64)
			for k, r := range e.replays {
				if r.notAfter < soonest {
					first, soonest = k, r.notAfter
				}
			}
			delete(e.replays, first)
		}
	}
	e.replays[*member] = replay{seq: seq, notAfter: notAfter}
}

func (e *endpoints) memberQuery(b []byte) ([]byte, error) {
	d := e.view.Load()
	if d == nil {
		return nil, ErrNoView
	}
	q, err := endpoint.DecodeMemberQuery(b, e.cfg.MaxTargets)
	if err != nil {
		return nil, err
	}
	dl := &q.Delegation
	if !bytes.Equal(dl.ChainID, e.chainID) {
		return nil, ErrChain
	}
	id := dl.Pool.ID()
	p, ok := d.Pool(&id)
	if !ok {
		return nil, ErrNotPool
	}
	at, ok := e.headTime()
	if !ok || !inWindow(at, dl.NotAfter) {
		return nil, ErrExpired
	}
	if !e.recent(q.Height, &q.HeaderHash) {
		return nil, ErrStale
	}
	mid := dl.Member.ID()
	now := e.mono()
	e.mu.Lock()
	replayed := e.replayedLocked(&mid, q.Seq)
	ready := e.poolRate.ready(&e.slot(p.Fact).pool, now)
	e.mu.Unlock()
	if replayed {
		return nil, ErrReplay
	}
	if !ready {
		return nil, ErrRate
	}
	if dl.Verify() != nil {
		return nil, ErrSignature
	}
	member, err := sig.ParsePublicKey(dl.Member.Alg, dl.Member.Bytes)
	if err != nil || !q.Verify(&member, e.chainID, nil) {
		return nil, ErrSignature
	}
	targets := make([]state.FID, 0, len(q.Targets))
	for i := range q.Targets {
		if n, ok := d.Lookup(&q.Targets[i]); ok && !n.Personal && d.Table.PoolLinked(p.Fact, n.Fact) {
			targets = append(targets, n.Fact)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.replayedLocked(&mid, q.Seq) {
		return nil, ErrReplay
	}
	if !e.poolRate.take(&e.slot(p.Fact).pool, now) {
		return nil, ErrRate
	}
	e.rememberLocked(&mid, q.Seq, dl.NotAfter, at)
	return e.answerLocked(targets), nil
}

func (e *endpoints) answerLocked(targets []state.FID) []byte {
	var out []byte
	count := 0
	for _, f := range targets {
		if int(f) < len(e.slots) && e.slots[f].record != nil && e.recent(e.slots[f].height, &e.slots[f].hash) {
			out = append(out, e.slots[f].record...)
			count++
		}
	}
	return append(codec.AppendArray(make([]byte, 0, len(out)+9), uint64(count)), out...)
}

func remoteIP(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	ip, err := netip.ParseAddr(host)
	return ip, err == nil
}

func (e *endpoints) serveMember(w http.ResponseWriter, req *http.Request) {
	ip, ok := remoteIP(req)
	if !ok || !e.sources.take(ip, e.mono()) {
		http.Error(w, ErrRate.Error(), http.StatusTooManyRequests)
		return
	}
	limit := int64(endpoint.MaxMemberQuery(e.cfg.MaxTargets))
	body, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	res, err := e.memberQuery(body)
	e.reply(w, res, err)
}
