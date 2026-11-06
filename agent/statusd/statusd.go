package statusd

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/crn4/writ/agent/control"
)

const maxError = 256

var (
	ErrSocket  = errors.New("status: path exists and is not a socket")
	ErrClients = errors.New("status: at least one client must be allowed")
)

type Status struct {
	Version   string `json:"version"`
	Network   string `json:"network"`
	Name      string `json:"name"`
	IPv6      string `json:"ipv6"`
	IPv4      string `json:"ipv4"`
	Fresh     bool   `json:"fresh"`
	FreshLeft int64  `json:"fresh_left"`
	LastRound int64  `json:"last_round"`
	RoundOK   bool   `json:"round_ok"`
	Up        bool   `json:"up"`
	Height    uint64 `json:"height"`
	DNS       string `json:"dns"`
	Error     string `json:"error"`
	Peers     []Peer `json:"peers"`
}

type Peer struct {
	Name      string `json:"name"`
	IPv6      string `json:"ipv6"`
	IPv4      string `json:"ipv4"`
	Handshake int64  `json:"handshake"`
	Relayed   bool   `json:"relayed"`
}

type Source interface {
	Public() Status
}

type Config struct {
	Timeout time.Duration
	Clients int
	Refresh time.Duration
}

type Server struct {
	l     net.Listener
	src   Source
	cfg   Config
	slots chan struct{}
	log   *slog.Logger
	mu    sync.Mutex
	last  []byte
	at    time.Time
}

func Listen(path string) (*net.UnixListener, error) {
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if err := control.CheckDir(dir); err != nil {
		return nil, err
	}
	path = filepath.Join(dir, filepath.Base(path))
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, ErrSocket
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	l.SetUnlinkOnClose(false)
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		os.Remove(path)
		return nil, err
	}
	return l, nil
}

func New(l net.Listener, src Source, cfg Config, log *slog.Logger) (*Server, error) {
	if cfg.Clients < 1 {
		return nil, ErrClients
	}
	return &Server{l: l, src: src, cfg: cfg, slots: make(chan struct{}, cfg.Clients), log: log}, nil
}

func (s *Server) Close() error { return s.l.Close() }

func (s *Server) Serve() error {
	wait := 5 * time.Millisecond
	for {
		c, err := s.l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil {
			s.log.Warn("status socket", "err", err)
			time.Sleep(wait)
			wait = min(2*wait, time.Second)
			continue
		}
		wait = 5 * time.Millisecond
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.answer(c)
			}()
		default:
			c.Close()
		}
	}
}

func (s *Server) answer(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(s.cfg.Timeout))
	if b := s.current(); b != nil {
		c.Write(b)
	}
}

func (s *Server) current() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last != nil && time.Since(s.at) < s.cfg.Refresh {
		return s.last
	}
	st := s.src.Public()
	if len(st.Error) > maxError {
		st.Error = st.Error[:maxError]
	}
	if st.Peers == nil {
		st.Peers = []Peer{}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return nil
	}
	s.last, s.at = b, time.Now()
	return b
}
