package statusd

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/gate"
)

const (
	maxError = 256
	spare    = 8 << 10
)

var (
	ErrSocket  = errors.New("status: path exists and is not a socket")
	ErrClients = errors.New("status: at least one client must be allowed")
	ErrWrite   = errors.New("status: the write time must be above 0")
)

type Status struct {
	Version   string   `json:"version"`
	Network   string   `json:"network"`
	Name      string   `json:"name"`
	IPv6      string   `json:"ipv6"`
	IPv4      string   `json:"ipv4"`
	Fresh     bool     `json:"fresh"`
	FreshLeft int64    `json:"fresh_left"`
	LastRound int64    `json:"last_round"`
	RoundOK   bool     `json:"round_ok"`
	Up        bool     `json:"up"`
	Height    uint64   `json:"height"`
	Protocol  uint64   `json:"protocol"`
	DNS       string   `json:"dns"`
	Error     string   `json:"error"`
	Code      string   `json:"code"`
	Snapshot  int      `json:"snapshot_fails"`
	StopsAt   int64    `json:"stops_at"`
	Peers     []Peer   `json:"peers"`
	Anchors   []Anchor `json:"anchors"`
}

type Anchor struct {
	URL     string `json:"url"`
	LastTry int64  `json:"last_try"`
	LastOK  int64  `json:"last_ok"`
	Error   string `json:"error"`
	Fails   uint32 `json:"fails"`
}

func Anchors(tries []gate.Try) []Anchor {
	out := make([]Anchor, 0, len(tries))
	for _, t := range tries {
		out = append(out, Anchor{URL: t.Name, LastTry: t.At, LastOK: t.OK, Error: t.Reason(), Fails: t.Fails})
	}
	return out
}

type Peer struct {
	Name      string `json:"name"`
	IPv6      string `json:"ipv6"`
	IPv4      string `json:"ipv4"`
	Handshake int64  `json:"handshake"`
	Relayed   bool   `json:"relayed"`
	State     string `json:"state"`
}

type Source interface {
	Public() Status
}

type Config struct {
	Timeout time.Duration
	Write   time.Duration
	Clients int
	Refresh time.Duration
	Reader  uint32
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

func Reader(name string) (uint32, error) {
	if name == "" {
		return 0, nil
	}
	if uid, err := strconv.ParseUint(name, 10, 32); err == nil {
		return uint32(uid), nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(uid), nil
}

func Listen(path string, reader uint32) (*net.UnixListener, error) {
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
	if err := own(path, reader); err != nil {
		l.Close()
		os.Remove(path)
		return nil, err
	}
	return l, nil
}

func own(path string, reader uint32) error {
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	if int(reader) == os.Geteuid() {
		return nil
	}
	return os.Chown(path, int(reader), -1)
}

func New(l net.Listener, src Source, cfg Config, log *slog.Logger) (*Server, error) {
	if cfg.Clients < 1 {
		return nil, ErrClients
	}
	if cfg.Write <= 0 {
		return nil, ErrWrite
	}
	return &Server{l: l, src: src, cfg: cfg, slots: make(chan struct{}, cfg.Clients), log: log}, nil
}

func (s *Server) Close() error { return s.l.Close() }

func (s *Server) Set(src Source) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.src, s.last = src, nil
}

const (
	CodeStarting = "starting"
	CodeSnapshot = "snapshot"
)

type Starting struct {
	version string
	wait    atomic.Pointer[string]
}

func NewStarting(version string) *Starting { return &Starting{version: version} }

func (s *Starting) Waiting(on bool, err error) {
	if !on {
		s.wait.Store(nil)
		return
	}
	why := ""
	if err != nil {
		why, _, _ = strings.Cut(err.Error(), "\n")
	}
	s.wait.Store(&why)
}

func (s *Starting) Public() Status {
	st := Status{Version: s.version, Code: CodeStarting}
	if w := s.wait.Load(); w != nil {
		st.Code, st.Error = CodeSnapshot, *w
	}
	return st
}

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

func (s *Server) allowed(c net.Conn) bool {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false
	}
	uid, err := control.PeerUID(uc)
	return err == nil && (uid == 0 || uid == s.cfg.Reader)
}

func (s *Server) answer(c net.Conn) {
	defer c.Close()
	end := time.Now().Add(s.cfg.Timeout)
	c.SetDeadline(end)
	if !s.allowed(c) {
		return
	}
	b := s.current()
	if b == nil {
		return
	}
	if uc, ok := c.(*net.UnixConn); ok {
		uc.SetWriteBuffer(2*len(b) + spare)
	}
	if w := time.Now().Add(s.cfg.Write); w.Before(end) {
		c.SetWriteDeadline(w)
	}
	c.Write(b)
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
	if st.Anchors == nil {
		st.Anchors = []Anchor{}
	}
	b, err := json.Marshal(st)
	if err != nil {
		return nil
	}
	s.last, s.at = b, time.Now()
	return b
}
