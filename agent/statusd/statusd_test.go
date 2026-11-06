package statusd

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type source struct {
	mu    sync.Mutex
	st    Status
	calls atomic.Int32
	hold  chan struct{}
}

func (s *source) Public() Status {
	s.calls.Add(1)
	if s.hold != nil {
		<-s.hold
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st
}

func (s *source) height(h uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Height = h
}

func dir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ws")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func start(t *testing.T, src Source, clients int) string {
	return startWith(t, src, Config{Timeout: time.Second, Clients: clients})
}

func startWith(t *testing.T, src Source, cfg Config) string {
	t.Helper()
	path := filepath.Join(dir(t), "status.sock")
	l, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(l, src, cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	go s.Serve()
	return path
}

func ask(t *testing.T, path string, send []byte) []byte {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if send != nil {
		c.Write(send)
	}
	b, err := io.ReadAll(c)
	if err != nil && !errors.Is(err, net.ErrClosed) && !strings.Contains(err.Error(), "reset") {
		t.Fatal(err)
	}
	return b
}

func TestAnswers(t *testing.T) {
	long := strings.Repeat("e", maxError+10)
	for _, c := range []struct {
		name string
		st   Status
		send []byte
		want Status
	}{
		{"full", Status{Version: "v", Network: "home", Name: "mac.home.internal", IPv6: "fd00::1", Fresh: true, FreshLeft: 240, Up: true, Height: 9,
			Peers: []Peer{{Name: "nas.home.internal", IPv6: "fd00::2", IPv4: "100.64.0.2", Handshake: 1800000000, Relayed: true}}}, nil,
			Status{Version: "v", Network: "home", Name: "mac.home.internal", IPv6: "fd00::1", Fresh: true, FreshLeft: 240, Up: true, Height: 9,
				Peers: []Peer{{Name: "nas.home.internal", IPv6: "fd00::2", IPv4: "100.64.0.2", Handshake: 1800000000, Relayed: true}}}},
		{"no peers is an empty list", Status{Network: "home"}, nil, Status{Network: "home", Peers: []Peer{}}},
		{"a long error is cut", Status{Error: long}, nil, Status{Error: long[:maxError], Peers: []Peer{}}},
		{"what the caller writes changes nothing", Status{Height: 3}, []byte{2, 0, 0, 0, 5, 'd', 'r', 'a', 'f', 't'}, Status{Height: 3, Peers: []Peer{}}},
	} {
		src := &source{st: c.st}
		path := start(t, src, 2)
		var got Status
		b := ask(t, path, c.send)
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("%s: %q %v", c.name, b, err)
		}
		gb, _ := json.Marshal(got)
		wb, _ := json.Marshal(c.want)
		if string(gb) != string(wb) {
			t.Fatalf("%s: got %s, want %s", c.name, gb, wb)
		}
		if strings.Contains(string(b), "null") {
			t.Fatalf("%s: null in %s", c.name, b)
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode().Perm() != 0o666 || info.Mode()&os.ModeSocket == 0 {
			t.Fatalf("%s: socket mode %v %v", c.name, info.Mode(), err)
		}
	}
}

func TestRefresh(t *testing.T) {
	for _, c := range []struct {
		name    string
		refresh time.Duration
		calls   int32
		height  uint64
	}{
		{"every request", 0, 2, 2},
		{"once within the refresh", time.Hour, 1, 1},
	} {
		src := &source{st: Status{Height: 1}}
		path := startWith(t, src, Config{Timeout: time.Second, Clients: 1, Refresh: c.refresh})
		ask(t, path, nil)
		src.height(2)
		var got Status
		if err := json.Unmarshal(ask(t, path, nil), &got); err != nil || got.Height != c.height || src.calls.Load() != c.calls {
			t.Fatalf("%s: height %d, calls %d, %v", c.name, got.Height, src.calls.Load(), err)
		}
	}
}

func TestClientsAtOnce(t *testing.T) {
	src := &source{hold: make(chan struct{})}
	path := start(t, src, 1)
	first, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	deadline := time.Now().Add(2 * time.Second)
	for src.calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if b := ask(t, path, nil); len(b) != 0 {
		t.Fatalf("a client over the limit was answered: %q", b)
	}
	close(src.hold)
	first.SetDeadline(time.Now().Add(2 * time.Second))
	if b, _ := io.ReadAll(first); !strings.HasPrefix(string(b), "{") {
		t.Fatalf("the first client: %q", b)
	}
}

func TestListen(t *testing.T) {
	shared := dir(t)
	if err := os.Chmod(shared, 0o777); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir(t), "status.sock")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(dir(t), "status.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	l.Close()
	for _, c := range []struct {
		name string
		path string
		ok   bool
		err  error
	}{
		{"a directory others can write", filepath.Join(shared, "status.sock"), false, nil},
		{"a file in the way", file, false, ErrSocket},
		{"a stale socket is replaced", stale, true, nil},
		{"a missing directory", filepath.Join(dir(t), "none", "status.sock"), false, nil},
	} {
		l, err := Listen(c.path)
		if c.ok != (err == nil) || c.err != nil && !errors.Is(err, c.err) {
			t.Fatalf("%s: %v", c.name, err)
		}
		if l != nil {
			l.Close()
			if _, err := os.Lstat(c.path); err != nil {
				t.Fatalf("%s: closing the listener removed the socket the child serves", c.name)
			}
		}
	}
	if _, err := New(nil, &source{}, Config{Timeout: time.Second}, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrClients) {
		t.Fatalf("no clients: %v", err)
	}
}
