package control

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	CmdStatus byte = 1
	CmdSign   byte = 2

	maxMessage = 1 << 20
	okReply    = 0
	errReply   = 1
)

var (
	ErrRefused = errors.New("control: caller not allowed")
	ErrTooLong = errors.New("control: message too long")
	ErrUnknown = errors.New("control: unknown command")
	ErrSocket  = errors.New("control: path exists and is not a socket")
	ErrFailed  = errors.New("control: the agent refused")
	ErrClients = errors.New("control: at least one client must be allowed")
	ErrDir     = errors.New("control: the socket's directory must belong to this user or root and be writable only by its owner")
)

type Status struct {
	Node      string `json:"node"`
	WireGuard string `json:"wireguard"`
	Height    uint64 `json:"height"`
	Fresh     bool   `json:"fresh"`
	Up        bool   `json:"up"`
	Peers     int    `json:"peers"`
	Symmetric bool   `json:"symmetric"`
	Relayed   int    `json:"relayed"`
	DNS       string  `json:"dns"`
	Routes    []Route `json:"routes"`
}

type Route struct {
	Gateway string `json:"gateway"`
	Prefix  string `json:"prefix"`
	State   string `json:"state"`
}

type Handler interface {
	Status() Status
	Sign(draft []byte) ([]byte, error)
}

type Server struct {
	l       *net.UnixListener
	h       Handler
	allowed func(uid uint32) bool
	timeout time.Duration
	slots   chan struct{}
	log     *slog.Logger
}

func Listen(path string, h Handler, allowed func(uid uint32) bool, timeout time.Duration, clients int, log *slog.Logger) (*Server, error) {
	if clients < 1 {
		return nil, ErrClients
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	if err := checkDir(dir); err != nil {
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
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	return &Server{l: l, h: h, allowed: allowed, timeout: timeout, slots: make(chan struct{}, clients), log: log}, nil
}

func (s *Server) Close() error { return s.l.Close() }

func (s *Server) Serve() error {
	wait := 5 * time.Millisecond
	for {
		c, err := s.l.AcceptUnix()
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil {
			s.log.Warn("control socket", "err", err)
			time.Sleep(wait)
			wait = min(2*wait, time.Second)
			continue
		}
		wait = 5 * time.Millisecond
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { <-s.slots }()
				s.serve(c)
			}()
		default:
			c.Close()
		}
	}
}

func (s *Server) serve(c *net.UnixConn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(s.timeout))
	uid, err := peerUID(c)
	if err != nil || !s.allowed(uid) {
		reply(c, errReply, []byte(ErrRefused.Error()))
		return
	}
	cmd, payload, err := read(c)
	if err != nil {
		return
	}
	switch cmd {
	case CmdStatus:
		b, err := json.Marshal(s.h.Status())
		if err != nil {
			reply(c, errReply, []byte(err.Error()))
			return
		}
		reply(c, okReply, b)
	case CmdSign:
		b, err := s.h.Sign(payload)
		if err != nil {
			reply(c, errReply, []byte(err.Error()))
			return
		}
		reply(c, okReply, b)
	default:
		reply(c, errReply, []byte(ErrUnknown.Error()))
	}
}

func read(r io.Reader) (byte, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(h[1:])
	if n > maxMessage {
		return 0, nil, ErrTooLong
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return 0, nil, err
	}
	return h[0], b, nil
}

func reply(w io.Writer, kind byte, b []byte) error {
	var h [5]byte
	h[0] = kind
	binary.BigEndian.PutUint32(h[1:], uint32(len(b)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

func Call(path string, cmd byte, payload []byte, timeout time.Duration) ([]byte, error) {
	if len(payload) > maxMessage {
		return nil, ErrTooLong
	}
	c, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if err := reply(c, cmd, payload); err != nil {
		return nil, err
	}
	kind, b, err := read(c)
	if err != nil {
		return nil, err
	}
	if kind != okReply {
		return nil, errors.Join(ErrFailed, errors.New(string(b)))
	}
	return b, nil
}

func GetStatus(path string, timeout time.Duration) (Status, error) {
	var s Status
	b, err := Call(path, CmdStatus, nil, timeout)
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

func Sign(path string, draft []byte, timeout time.Duration) ([]byte, error) {
	return Call(path, CmdSign, draft, timeout)
}
