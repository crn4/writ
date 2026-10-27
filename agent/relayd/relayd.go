package relayd

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/nodes"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/relay"
	"github.com/crn4/writ/state"
)

var ErrConfig = errors.New("relay: invalid config")

type Config struct {
	ChainID      []byte
	Secret       [32]byte
	Epoch        time.Duration
	Session      time.Duration
	MaxPacket    int
	NodeRate     float64
	NodeBytes    float64
	HelloRate    float64
	RegisterRate float64
	Now          func() time.Time
}

func (c *Config) valid() bool {
	return c.Epoch > 0 && c.Session > 0 && c.MaxPacket >= relay.MinPacket && c.NodeRate > 0 && c.NodeBytes >= float64(c.MaxPacket) &&
		c.HelloRate > 0 && c.RegisterRate > 0
}

type bucket struct {
	tokens float64
	last   time.Time
}

func (b *bucket) take(now time.Time, rate, burst, n float64) bool {
	b.tokens = min(burst, b.tokens+now.Sub(b.last).Seconds()*rate)
	b.last = now
	if b.tokens < n {
		return false
	}
	b.tokens -= n
	return true
}

type session struct {
	id      op.KeyID
	addr    netip.AddrPort
	expires time.Time
	packets bucket
	bytes   bucket
}

type Server struct {
	cfg      Config
	view     atomic.Pointer[nodes.Directory]
	gen      uint64
	sessions []session
	byAddr   map[netip.AddrPort]state.FID
	hellos   bucket
	regs     bucket
	start    time.Time
	mac      hash.Hash
	sum      [sha256.Size]byte
	msg      []byte
}

func New(cfg Config) (*Server, error) {
	if !cfg.valid() {
		return nil, ErrConfig
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{cfg: cfg, start: cfg.Now(), byAddr: map[netip.AddrPort]state.FID{}, mac: hmac.New(sha256.New, cfg.Secret[:]), msg: make([]byte, 0, 512)}, nil
}

func (s *Server) Apply(d *nodes.Directory) (int, error) {
	s.view.Store(d)
	return d.Len(), nil
}

func (s *Server) Stale() { s.view.Store(nil) }

func (s *Server) Sweep() {}

func (s *Server) nonce(from netip.AddrPort, epoch int64) relay.Nonce {
	var b [8 + 16 + 2]byte
	binary.BigEndian.PutUint64(b[:8], uint64(epoch))
	a := from.Addr().As16()
	copy(b[8:24], a[:])
	binary.BigEndian.PutUint16(b[24:], from.Port())
	s.mac.Reset()
	s.mac.Write(b[:])
	return relay.Nonce(s.mac.Sum(s.sum[:0])[:relay.NonceSize])
}

func (s *Server) epoch(now time.Time) int64 { return int64(now.Sub(s.start) / s.cfg.Epoch) }

func (s *Server) live(f state.FID, now time.Time) *session {
	if int(f) >= len(s.sessions) || !s.sessions[f].addr.IsValid() || now.After(s.sessions[f].expires) {
		return nil
	}
	return &s.sessions[f]
}

func (s *Server) drop(f state.FID) {
	if int(f) < len(s.sessions) && s.sessions[f].addr.IsValid() {
		delete(s.byAddr, s.sessions[f].addr)
		ss := &s.sessions[f]
		ss.id, ss.addr, ss.expires = op.KeyID{}, netip.AddrPort{}, time.Time{}
	}
}

func (s *Server) review(d *nodes.Directory) {
	if g := d.Table.Generation(); g != s.gen {
		s.gen = g
		for f := range s.sessions {
			if !d.Table.InForce(state.FID(f)) {
				s.drop(state.FID(f))
			}
		}
	}
}

func (s *Server) Handle(b []byte, from netip.AddrPort, out []byte) ([]byte, netip.AddrPort) {
	from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
	d := s.view.Load()
	if d == nil {
		return nil, netip.AddrPort{}
	}
	s.review(d)
	now := s.cfg.Now()
	switch {
	case relay.IsData(b):
		return s.data(d, b, from, now)
	case relay.IsHello(b):
		if !s.hellos.take(now, s.cfg.HelloRate, s.cfg.HelloRate, 1) {
			return nil, netip.AddrPort{}
		}
		n := s.nonce(from, s.epoch(now))
		return relay.AppendChallenge(out[:0], &n), from
	case relay.IsRegister(b):
		return s.register(d, b, from, now, out)
	}
	return nil, netip.AddrPort{}
}

func (s *Server) register(d *nodes.Directory, b []byte, from netip.AddrPort, now time.Time, out []byte) ([]byte, netip.AddrPort) {
	r, err := relay.DecodeRegister(b)
	if err != nil {
		return nil, netip.AddrPort{}
	}
	id := r.Node.ID()
	n, ok := d.Lookup(&id)
	if !ok {
		return nil, netip.AddrPort{}
	}
	e := s.epoch(now)
	cur, prev := s.nonce(from, e), s.nonce(from, e-1)
	if !hmac.Equal(r.Nonce[:], cur[:]) && !hmac.Equal(r.Nonce[:], prev[:]) {
		return nil, netip.AddrPort{}
	}
	if !s.regs.take(now, s.cfg.RegisterRate, s.cfg.RegisterRate, 1) {
		return nil, netip.AddrPort{}
	}
	if !r.Verify(&n.Key, s.cfg.ChainID, s.msg) {
		return nil, netip.AddrPort{}
	}
	if other, ok := s.byAddr[from]; ok && other != n.Fact {
		s.drop(other)
	}
	if int(n.Fact) >= len(s.sessions) {
		s.sessions = append(s.sessions, make([]session, int(n.Fact)+1-len(s.sessions))...)
	}
	ss := &s.sessions[n.Fact]
	s.drop(n.Fact)
	if ss.bytes.last.IsZero() {
		ss.packets = bucket{tokens: s.cfg.NodeRate, last: now}
		ss.bytes = bucket{tokens: s.cfg.NodeBytes, last: now}
	}
	ss.id, ss.addr, ss.expires = n.ID, from, now.Add(s.cfg.Session)
	s.byAddr[from] = n.Fact
	return relay.AppendAck(out[:0], &r.Nonce), from
}

func (s *Server) data(d *nodes.Directory, b []byte, from netip.AddrPort, now time.Time) ([]byte, netip.AddrPort) {
	id, p, ok := relay.ParseData(b, s.cfg.MaxPacket)
	if !ok {
		return nil, netip.AddrPort{}
	}
	src, ok := s.byAddr[from]
	if !ok {
		return nil, netip.AddrPort{}
	}
	ss := s.live(src, now)
	if ss == nil {
		return nil, netip.AddrPort{}
	}
	dn, ok := d.Lookup(id)
	if !ok || !d.Table.Linked(src, dn.Fact) {
		return nil, netip.AddrPort{}
	}
	ds := s.live(dn.Fact, now)
	if ds == nil {
		return nil, netip.AddrPort{}
	}
	if !ss.packets.take(now, s.cfg.NodeRate, s.cfg.NodeRate, 1) || !ss.bytes.take(now, s.cfg.NodeBytes, s.cfg.NodeBytes, float64(len(p))) {
		return nil, netip.AddrPort{}
	}
	*id = ss.id
	return b, ds.addr
}

func (s *Server) Serve(c *net.UDPConn) error {
	buf := make([]byte, relay.HeaderSize+s.cfg.MaxPacket+1)
	out := make([]byte, 0, relay.Size)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return nil
		}
		if err != nil {
			continue
		}
		if reply, to := s.Handle(buf[:n], from, out); reply != nil {
			c.WriteToUDPAddrPort(reply, to)
		}
	}
}
