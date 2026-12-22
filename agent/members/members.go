package members

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/netip"
	"time"

	"github.com/crn4/writ/access"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/sig"
	"github.com/crn4/writ/state"
)

var ErrConfig = errors.New("members: invalid config")

type Config struct {
	MaxMembers int
	Deny       int
	Queue      int
	Idle       time.Duration
}

type Activity struct {
	WireGuard [32]byte
	Last      time.Time
}

type Deps struct {
	Now      func() time.Time
	Wall     func() time.Time
	Node     *sig.PrivateKey
	Send     func(to netip.AddrPort, b []byte)
	Activity func(dst []Activity) []Activity
	Receive  func(on bool)
	Log      *slog.Logger
}

type View struct {
	State *state.State
	Table *access.Table
	Self  state.FID
	Base  *dataplane.Config
}

type reason uint8

const (
	accepted reason = iota
	noView
	pendingAlready
	left
	notPool
	full
	poolFull
	retired
	unlinked
	personal
	otherChain
	expired
	tooLong
	knownKey
	taken
	badSignature
)

type entry struct {
	m      dataplane.Member
	poolID op.KeyID
	key    sig.PublicKey
	deleg  []byte
	chain  []byte
	label  string
	seen   time.Time
}

type denied struct {
	member op.KeyID
	until  uint64
}

type job struct {
	req   intro.Request
	in    intro.Introduction
	pool  state.FID
	epoch uint64
	ok    bool
	key   sig.PublicKey
}

type Registry struct {
	cfg      Config
	deps     Deps
	queue    chan intro.Request
	ready    chan struct{}
	results  chan *job
	entries  []entry
	left     []denied
	pending  []*job
	view     View
	has      bool
	gen      uint64
	epoch    uint64
	nextIdle time.Time
	acts     []Activity
}

func New(cfg Config, deps Deps) (*Registry, error) {
	if cfg.MaxMembers < 1 || cfg.Deny < 1 || cfg.Queue < 1 || cfg.Idle <= 0 || deps.Now == nil || deps.Wall == nil || deps.Node == nil ||
		deps.Send == nil || deps.Activity == nil || deps.Receive == nil || deps.Log == nil {
		return nil, ErrConfig
	}
	return &Registry{cfg: cfg, deps: deps, queue: make(chan intro.Request, cfg.Queue), ready: make(chan struct{}, 1),
		results: make(chan *job, cfg.MaxMembers)}, nil
}

func (r *Registry) Queue() chan<- intro.Request { return r.queue }

func (r *Registry) Ready() <-chan struct{} { return r.ready }

func (r *Registry) Notify() {
	select {
	case r.ready <- struct{}{}:
	default:
	}
}

func (r *Registry) Members() []dataplane.Member {
	out := make([]dataplane.Member, len(r.entries))
	for i := range r.entries {
		out[i] = r.entries[i].m
	}
	return out
}

func unix(t time.Time) uint64 { return uint64(max(t.Unix(), 0)) }

func (r *Registry) expire(now uint64) {
	r.remove(func(e *entry) bool { return now >= e.m.NotAfter }, "expired")
}

func (r *Registry) Generation() uint64 {
	now := unix(r.deps.Now())
	r.expire(now)
	r.left = deleteExpired(r.left, now)
	return r.gen
}

func (r *Registry) Clear() {
	r.epoch++
	r.pending = r.pending[:0]
	r.has = false
	r.view = View{}
	r.receive(false)
	r.remove(func(*entry) bool { return true }, "stale")
}

func (r *Registry) receive(on bool) { r.deps.Receive(on) }

func receiving(v *View) bool {
	s, t := v.State, v.Table
	if s.Node(v.Self).Personal {
		return false
	}
	for i := range s.FactCount() {
		f := state.FID(i)
		if s.Fact(f).Kind == state.FactPool && s.HolderInForce(f, t.Time()) && t.PoolLinked(f, v.Self) {
			return true
		}
	}
	return false
}

func (r *Registry) Attach(v View) *dataplane.Config {
	r.view, r.has = v, true
	r.receive(receiving(&v))
	r.expire(unix(r.deps.Now()))
	r.remove(func(e *entry) bool { return !r.keep(&v, e) }, "revoked")
	c, refused := v.Base.WithMembers(r.Members())
	r.dropRefused(refused, "taken")
	return c
}

func (r *Registry) Drop(refused []dataplane.Member) { r.dropRefused(refused, "refused by the tunnel") }

func (r *Registry) dropRefused(refused []dataplane.Member, why string) {
	if len(refused) == 0 {
		return
	}
	r.remove(func(e *entry) bool {
		for i := range refused {
			if refused[i].WireGuard == e.m.WireGuard && refused[i].Key == e.m.Key {
				return true
			}
		}
		return false
	}, why)
}

func (r *Registry) keep(v *View, e *entry) bool {
	s, t := v.State, v.Table
	return int(e.m.Pool) < s.FactCount() && s.Fact(e.m.Pool).Kind == state.FactPool &&
		s.HolderInForce(e.m.Pool, t.Time()) && !s.Node(v.Self).Personal && t.PoolLinked(e.m.Pool, v.Self) &&
		bytes.Equal(e.chain, s.ChainID()) && !known(s, &e.m.Key, &e.m.WireGuard)
}

func known(s *state.State, member *op.KeyID, wg *[32]byte) bool {
	if _, ok := s.KeyByID(*member); ok {
		return true
	}
	_, ok := s.KeyByID(op.WireGuardID(wg))
	return ok
}

func (r *Registry) remove(drop func(*entry) bool, why string) {
	kept := r.entries[:0]
	for i := range r.entries {
		e := &r.entries[i]
		if drop(e) {
			r.audit("pool member removed", e, why)
			r.gen++
			continue
		}
		kept = append(kept, *e)
	}
	clear(r.entries[len(kept):])
	r.entries = kept
}

func (r *Registry) audit(msg string, e *entry, why string) {
	r.deps.Log.Info(msg, "pool", hex.EncodeToString(e.poolID[:]), "member", hex.EncodeToString(e.m.Key[:]), "label", e.label,
		"not_after", e.m.NotAfter, "reason", why)
}

func (r *Registry) Admit() {
	now := r.deps.Now()
	r.idle()
	for done := false; !done; {
		select {
		case j := <-r.results:
			r.apply(j, now)
		default:
			done = true
		}
	}
	for range cap(r.queue) {
		select {
		case q := <-r.queue:
			q.Release()
			r.handle(&q, now)
		default:
			return
		}
	}
}

func (r *Registry) idle() {
	wall := r.deps.Wall()
	if len(r.entries) == 0 || wall.Before(r.nextIdle) {
		return
	}
	r.nextIdle = wall.Add(max(r.cfg.Idle/4, time.Second))
	r.acts = r.deps.Activity(r.acts[:0])
	r.remove(func(e *entry) bool {
		last := e.seen
		for i := range r.acts {
			if r.acts[i].WireGuard == e.m.WireGuard && r.acts[i].Last.After(last) {
				last = r.acts[i].Last
			}
		}
		return wall.Sub(last) >= r.cfg.Idle
	}, "idle")
}

func (r *Registry) find(member *op.KeyID) int {
	for i := range r.entries {
		if r.entries[i].m.Key == *member {
			return i
		}
	}
	return -1
}

func (r *Registry) handle(q *intro.Request, now time.Time) {
	switch intro.Kind(q.Bytes()) {
	case intro.Introduce:
		r.introduce(q, now)
	case intro.Leave:
		r.leave(q, now)
	}
}

func (r *Registry) introduce(q *intro.Request, now time.Time) {
	id, cookie, ok := intro.IntroduceHeader(q.Bytes())
	if !ok {
		return
	}
	if i := r.find(&id); i >= 0 {
		e := &r.entries[i]
		end := q.Size - sig.SignatureSize
		if bytes.Equal(e.deleg, q.Buf[intro.IntroduceHead:end]) {
			nonce := intro.IntroduceNonce(q.Bytes())
			r.ack(q.From, &e.m.Key, e.m.NotAfter, &cookie, &nonce)
		}
		return
	}
	j := &job{req: *q, epoch: r.epoch}
	if intro.ParseIntroduce(j.req.Bytes(), &j.in) != nil {
		return
	}
	if r.check(&j.in, &j.pool, unix(now)) != accepted {
		return
	}
	r.pending = append(r.pending, j)
	go r.verify(j)
}

func (r *Registry) verify(j *job) {
	d := &j.in.Delegation
	if d.Verify() == nil {
		if k, err := sig.ParsePublicKey(d.Member.Alg, d.Member.Bytes); err == nil && intro.VerifyIntroduce(j.req.Bytes(), &k) {
			j.ok, j.key = true, k
		}
	}
	r.results <- j
	r.Notify()
}

func (r *Registry) apply(j *job, now time.Time) {
	for i, p := range r.pending {
		if p == j {
			r.pending = append(r.pending[:i], r.pending[i+1:]...)
			break
		}
	}
	if j.epoch != r.epoch || !j.ok {
		return
	}
	var pool state.FID
	if r.find(&j.in.Member) >= 0 || r.check(&j.in, &pool, unix(now)) != accepted || pool != j.pool {
		return
	}
	d := &j.in.Delegation
	s := r.view.State
	e := entry{m: r.member(s, pool, d), poolID: d.Pool.ID(), key: j.key, deleg: d.Append(nil), chain: bytes.Clone(d.ChainID), label: string(d.Label), seen: r.deps.Wall()}
	r.entries = append(r.entries, e)
	r.gen++
	r.audit("pool member accepted", &e, "introduced")
	r.ack(j.req.From, &j.in.Member, d.NotAfter, &j.in.Cookie, &j.in.Nonce)
}

func (r *Registry) ack(to netip.AddrPort, member *op.KeyID, notAfter uint64, cookie *intro.MAC, nonce *intro.Nonce) {
	b, err := intro.AppendAck(nil, r.view.State.ChainID(), member, notAfter, cookie, nonce, r.deps.Node, rand.Reader)
	if err != nil {
		r.deps.Log.Warn("pool member ack", "err", err)
		return
	}
	r.deps.Send(to, b)
}

func (r *Registry) member(s *state.State, pool state.FID, d *delegation.Delegation) dataplane.Member {
	return dataplane.Member{Pool: pool, Key: d.Member.ID(), WireGuard: d.WireGuard, NotAfter: d.NotAfter,
		IPv6: dataplane.MemberAddress(s.Params().NetworkPrefix, s.Key(s.Pool(pool).Key).Raw(), d.Member.Bytes)}
}

func (r *Registry) check(in *intro.Introduction, pool *state.FID, now uint64) reason {
	if !r.has {
		return noView
	}
	d := &in.Delegation
	for _, p := range r.pending {
		if p.in.Member == in.Member || p.in.Delegation.WireGuard == d.WireGuard {
			return pendingAlready
		}
	}
	for _, l := range r.left {
		if l.member == in.Member && now < l.until {
			return left
		}
	}
	v := &r.view
	s, t := v.State, v.Table
	k, ok := s.KeyByID(d.Pool.ID())
	if !ok || s.Key(k).Role != state.RolePool || s.Fact(state.FID(s.Key(k).Owner)).Kind != state.FactPool {
		return notPool
	}
	*pool = state.FID(s.Key(k).Owner)
	if len(r.entries)+len(r.pending) >= r.cfg.MaxMembers {
		return full
	}
	if r.ofPool(*pool) >= int(s.Pool(*pool).MemberLimit) {
		return poolFull
	}
	switch {
	case !s.HolderInForce(*pool, t.Time()):
		return retired
	case s.Node(v.Self).Personal:
		return personal
	case !t.PoolLinked(*pool, v.Self):
		return unlinked
	case !bytes.Equal(d.ChainID, s.ChainID()):
		return otherChain
	case now >= d.NotAfter:
		return expired
	case d.NotAfter > now+delegation.MaxLifetime:
		return tooLong
	case known(s, &in.Member, &d.WireGuard):
		return knownKey
	}
	ms := append(r.Members(), r.member(s, *pool, d))
	for _, p := range r.pending {
		ms = append(ms, r.member(s, p.pool, &p.in.Delegation))
	}
	if _, refused := v.Base.WithMembers(ms); len(refused) > 0 {
		return taken
	}
	return accepted
}

func (r *Registry) ofPool(pool state.FID) int {
	n := 0
	for i := range r.entries {
		if r.entries[i].m.Pool == pool {
			n++
		}
	}
	for _, p := range r.pending {
		if p.pool == pool {
			n++
		}
	}
	return n
}

func (r *Registry) leave(q *intro.Request, now time.Time) {
	id, _, ok := intro.LeaveHeader(q.Bytes())
	if !ok {
		return
	}
	i := r.find(&id)
	if i < 0 || !intro.VerifyLeave(q.Bytes(), &r.entries[i].key) {
		return
	}
	t := unix(now)
	r.left = deleteExpired(r.left, t)
	if len(r.left) >= r.cfg.Deny {
		return
	}
	r.left = append(r.left, denied{member: id, until: r.entries[i].m.NotAfter})
	r.remove(func(e *entry) bool { return e.m.Key == id }, "left")
}

func deleteExpired(l []denied, now uint64) []denied {
	kept := l[:0]
	for _, d := range l {
		if now < d.until {
			kept = append(kept, d)
		}
	}
	return kept
}
