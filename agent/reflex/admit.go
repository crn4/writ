package reflex

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/op"
	"golang.zx2c4.com/wireguard/conn"
)

var ErrAdmission = errors.New("reflex: invalid admission settings")

type Admission struct {
	Queue         chan<- intro.Request
	Notify        func()
	Rotate        time.Duration
	CookieRate    float64
	IntroduceRate float64
	Buckets       int
	SourceFloor   float64
	QueueShare    int
	Clock         func() time.Time
	Since         func() time.Duration
}

type secrets struct {
	at   time.Time
	cur  [32]byte
	prev [32]byte
	old  bool
}

type rate struct {
	interval int64
	tau      int64
}

func newRate(perSecond, burst float64) rate {
	iv := int64(float64(time.Second) / perSecond)
	return rate{interval: iv, tau: int64(max(burst-1, 0) * float64(iv))}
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

type origin struct {
	share  gcra
	floor  gcra
	queued atomic.Int32
}

type class struct {
	all     gcra
	rate    rate
	floor   rate
	origins []origin
}

func newClass(perSecond, floor float64, n int) class {
	return class{rate: newRate(perSecond, perSecond), floor: newRate(floor, 1), origins: make([]origin, n)}
}

func (c *class) take(now int64, s *origin) bool {
	return s.share.take(now, &c.rate) && c.any(now, s)
}

func (c *class) any(now int64, s *origin) bool {
	return c.all.take(now, &c.rate) || s.floor.take(now, &c.floor)
}

type admission struct {
	Admission
	secret  atomic.Pointer[secrets]
	spread  [32]byte
	on      atomic.Bool
	hellos  class
	entries class
}

func (b *Bind) Admit(a *Admission) error {
	if a == nil {
		b.admit.Store(nil)
		return nil
	}
	if a.Queue == nil || a.Rotate <= 0 || a.CookieRate < 1 || a.IntroduceRate < 1 || a.Buckets < 1 || a.SourceFloor <= 0 ||
		a.QueueShare < 1 || a.QueueShare > cap(a.Queue) {
		return ErrAdmission
	}
	ad := &admission{Admission: *a, hellos: newClass(a.CookieRate, a.SourceFloor, a.Buckets), entries: newClass(a.IntroduceRate, a.SourceFloor, a.Buckets)}
	if ad.Clock == nil {
		ad.Clock = time.Now
	}
	if ad.Since == nil {
		start := time.Now()
		ad.Since = func() time.Duration { return time.Since(start) }
	}
	s := &secrets{at: ad.Clock()}
	if _, err := rand.Read(s.cur[:]); err != nil {
		return err
	}
	if _, err := rand.Read(ad.spread[:]); err != nil {
		return err
	}
	ad.secret.Store(s)
	b.admit.Store(ad)
	return nil
}

func (b *Bind) Receiving(on bool) {
	if ad := b.admit.Load(); ad != nil {
		ad.on.Store(on)
	}
}

func (a *admission) keys(now time.Time) *secrets {
	s := a.secret.Load()
	age := now.Sub(s.at)
	if age < a.Rotate {
		return s
	}
	n := &secrets{at: now}
	if _, err := rand.Read(n.cur[:]); err != nil {
		return s
	}
	if age < 2*a.Rotate {
		n.prev, n.old = s.cur, true
	}
	if a.secret.CompareAndSwap(s, n) {
		return n
	}
	return a.secret.Load()
}

func cookie(key *[32]byte, src netip.AddrPort, id *op.KeyID, out *intro.MAC) {
	var in [sha256.BlockSize + 18 + op.KeyIDSize]byte
	var outer [sha256.BlockSize + sha256.Size]byte
	for i := range sha256.BlockSize {
		k := byte(0)
		if i < len(key) {
			k = key[i]
		}
		in[i], outer[i] = k^0x36, k^0x5c
	}
	a := src.Addr().Unmap().As16()
	copy(in[sha256.BlockSize:], a[:])
	binary.BigEndian.PutUint16(in[sha256.BlockSize+16:], src.Port())
	copy(in[sha256.BlockSize+18:], id[:])
	inner := sha256.Sum256(in[:])
	copy(outer[sha256.BlockSize:], inner[:])
	sum := sha256.Sum256(outer[:])
	copy(out[:], sum[:])
}

func (a *admission) valid(now time.Time, src netip.AddrPort, id *op.KeyID, got *intro.MAC) bool {
	s := a.keys(now)
	var want intro.MAC
	cookie(&s.cur, src, id, &want)
	ok := subtle.ConstantTimeCompare(want[:], got[:])
	if s.old {
		cookie(&s.prev, src, id, &want)
		ok |= subtle.ConstantTimeCompare(want[:], got[:])
	}
	return ok == 1
}

func (a *admission) bucket(src netip.AddrPort) int {
	var in [32 + 1 + 6]byte
	copy(in[:], a.spread[:])
	ip := src.Addr().Unmap()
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
	return int(binary.LittleEndian.Uint64(sum[:]) % uint64(a.Buckets))
}

func (b *Bind) introduction(m []byte, ep conn.Endpoint) {
	kind := intro.Kind(m)
	if kind == intro.Cookie || kind == intro.Ack {
		if b.exchanging.Load() > 0 {
			b.reply(m, ep)
		}
		return
	}
	ad := b.admit.Load()
	if ad == nil || !ad.on.Load() {
		return
	}
	now := ad.Clock()
	ns := int64(ad.Since())
	src := unmap(source(ep))
	switch kind {
	case intro.Hello:
		n, id, ok := intro.ParseHello(m)
		if !ok {
			return
		}
		s := &ad.hellos.origins[ad.bucket(src)]
		if !ad.hellos.any(ns, s) {
			return
		}
		var mac intro.MAC
		cookie(&ad.keys(now).cur, src, &id, &mac)
		var buf [intro.CookieSize]byte
		b.Bind.Send([][]byte{intro.AppendCookie(buf[:0], &n, &id, &mac)}, ep)
	case intro.Introduce:
		id, mac, ok := intro.IntroduceHeader(m)
		if ok && ad.valid(now, src, &id, &mac) {
			ad.enqueue(m, src, ns)
		}
	case intro.Leave:
		id, mac, ok := intro.LeaveHeader(m)
		if ok && ad.valid(now, src, &id, &mac) {
			ad.enqueue(m, src, ns)
		}
	}
}

func (a *admission) enqueue(m []byte, src netip.AddrPort, now int64) {
	s := &a.entries.origins[a.bucket(src)]
	if !a.entries.take(now, s) {
		return
	}
	if s.queued.Add(1) > int32(a.QueueShare) {
		s.queued.Add(-1)
		return
	}
	var r intro.Request
	r.From, r.Held, r.Size = src, &s.queued, uint16(copy(r.Buf[:], m))
	select {
	case a.Queue <- r:
		if a.Notify != nil {
			a.Notify()
		}
	default:
		s.queued.Add(-1)
	}
}
