package dnsd

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/dns"
)

const (
	MaxQuery     = dns.UDPSize
	lengthPrefix = 2
)

var ErrConfig = errors.New("dnsd: invalid configuration")

type Config struct {
	Zone     []byte
	Clients  int
	Idle     time.Duration
	Pause    time.Duration
	Inflight int
}

type Server struct {
	cfg     Config
	table   atomic.Pointer[dns.Table]
	free    chan int
	mu      sync.Mutex
	conns   []net.Conn
	closers []io.Closer
	closed  bool
	wg      sync.WaitGroup
	up      atomic.Pointer[Upstream]
	slots   chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
}

func New(cfg Config) (*Server, error) {
	if len(cfg.Zone) == 0 || cfg.Clients < 1 || cfg.Idle <= 0 || cfg.Pause <= 0 || cfg.Inflight < 1 {
		return nil, ErrConfig
	}
	s := &Server{cfg: cfg, free: make(chan int, cfg.Clients), conns: make([]net.Conn, cfg.Clients), slots: make(chan struct{}, cfg.Inflight)}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	for i := range cfg.Clients {
		s.free <- i
	}
	return s, nil
}

func (s *Server) Set(t *dns.Table) { s.table.Store(t) }

func (s *Server) SetUpstream(u *Upstream) { s.up.Store(u) }

func (s *Server) Forwarding() bool { return s.up.Load() != nil }

func (s *Server) forward(from netip.Addr, q []byte) *Upstream {
	up := s.up.Load()
	if up == nil || !up.allowed(from) || !dns.Forwardable(q) {
		return nil
	}
	return up
}

func (s *Server) Serve(udp *net.UDPConn, tcp *net.TCPListener) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		udp.Close()
		tcp.Close()
		return net.ErrClosed
	}
	s.closers = append(s.closers, udp, tcp)
	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		s.serveUDP(udp)
	}()
	go func() {
		defer s.wg.Done()
		s.serveTCP(tcp)
	}()
	return nil
}

func (s *Server) Close() {
	s.cancel()
	s.mu.Lock()
	s.closed = true
	for _, c := range s.closers {
		c.Close()
	}
	for _, c := range s.conns {
		if c != nil {
			c.Close()
		}
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Server) serveUDP(c *net.UDPConn) {
	var in [MaxQuery + 1]byte
	var out [dns.MaxReply]byte
	for {
		n, from, err := c.ReadFromUDPAddrPort(in[:])
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil || n > MaxQuery {
			continue
		}
		if up := s.forward(from.Addr(), in[:n]); up != nil {
			s.relay(c, from, up, in[:n])
			continue
		}
		if reply := dns.Respond(s.table.Load(), s.cfg.Zone, in[:n], out[:]); reply != nil {
			c.WriteToUDPAddrPort(reply, from)
		}
	}
}

func (s *Server) serveTCP(l *net.TCPListener) {
	for {
		c, err := l.AcceptTCP()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(s.cfg.Pause)
			continue
		}
		var slot int
		select {
		case slot = <-s.free:
		default:
			c.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			c.Close()
			s.free <- slot
			return
		}
		s.conns[slot] = c
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			s.serveConn(c)
			s.mu.Lock()
			s.conns[slot] = nil
			s.mu.Unlock()
			c.Close()
			s.free <- slot
		}()
	}
}

func (s *Server) serveConn(c *net.TCPConn) {
	var in [MaxQuery]byte
	var out [lengthPrefix + dns.MaxReply]byte
	for {
		c.SetDeadline(time.Now().Add(s.cfg.Idle))
		if _, err := io.ReadFull(c, in[:lengthPrefix]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(in[:]))
		if n < 1 || n > MaxQuery {
			return
		}
		if _, err := io.ReadFull(c, in[:n]); err != nil {
			return
		}
		if up := s.forward(remote(c), in[:n]); up != nil {
			reply := up.exchange(s.ctx, in[:n], true, s.Forwarding)
			if reply == nil {
				return
			}
			c.SetDeadline(time.Now().Add(s.cfg.Idle))
			if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)); err != nil {
				return
			}
			continue
		}
		reply := dns.Respond(s.table.Load(), s.cfg.Zone, in[:n], out[lengthPrefix:])
		if reply == nil {
			return
		}
		binary.BigEndian.PutUint16(out[:], uint16(len(reply)))
		if _, err := c.Write(out[:lengthPrefix+len(reply)]); err != nil {
			return
		}
	}
}

func remote(c *net.TCPConn) netip.Addr {
	a, ok := c.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return netip.Addr{}
	}
	return a.AddrPort().Addr()
}

func (s *Server) relay(c *net.UDPConn, to netip.AddrPort, up *Upstream, in []byte) {
	select {
	case s.slots <- struct{}{}:
	default:
		return
	}
	q := append([]byte(nil), in...)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		<-s.slots
		return
	}
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		defer func() { <-s.slots }()
		if reply := up.exchange(s.ctx, q, false, s.Forwarding); reply != nil {
			c.WriteToUDPAddrPort(reply, to)
		}
	}()
}
