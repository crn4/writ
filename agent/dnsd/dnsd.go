package dnsd

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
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
	Zone    []byte
	Clients int
	Idle    time.Duration
	Pause   time.Duration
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
}

func New(cfg Config) (*Server, error) {
	if len(cfg.Zone) == 0 || cfg.Clients < 1 || cfg.Idle <= 0 || cfg.Pause <= 0 {
		return nil, ErrConfig
	}
	s := &Server{cfg: cfg, free: make(chan int, cfg.Clients), conns: make([]net.Conn, cfg.Clients)}
	for i := range cfg.Clients {
		s.free <- i
	}
	return s, nil
}

func (s *Server) Set(t *dns.Table) { s.table.Store(t) }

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
