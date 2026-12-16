package statusd

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crn4/writ/gate"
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

var me = uint32(os.Geteuid())

func start(t *testing.T, src Source, clients int) string {
	return startWith(t, src, Config{Timeout: time.Second, Write: time.Second, Clients: clients, Reader: me})
}

func startWith(t *testing.T, src Source, cfg Config) string {
	t.Helper()
	path := filepath.Join(dir(t), "status.sock")
	l, err := Listen(path, me)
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
				Peers: []Peer{{Name: "nas.home.internal", IPv6: "fd00::2", IPv4: "100.64.0.2", Handshake: 1800000000, Relayed: true}}, Anchors: []Anchor{}}},
		{"anchors", Status{Network: "home", Anchors: []Anchor{{URL: "https://192.0.2.1:26658", LastTry: 1800000100, LastOK: 1800000000, Error: "http 503", Fails: 2}}}, nil,
			Status{Network: "home", Peers: []Peer{}, Anchors: []Anchor{{URL: "https://192.0.2.1:26658", LastTry: 1800000100, LastOK: 1800000000, Error: "http 503", Fails: 2}}}},
		{"no peers is an empty list", Status{Network: "home"}, nil, Status{Network: "home", Peers: []Peer{}, Anchors: []Anchor{}}},
		{"a long error is cut", Status{Error: long}, nil, Status{Error: long[:maxError], Peers: []Peer{}, Anchors: []Anchor{}}},
		{"what the caller writes changes nothing", Status{Height: 3}, []byte{2, 0, 0, 0, 5, 'd', 'r', 'a', 'f', 't'}, Status{Height: 3, Peers: []Peer{}, Anchors: []Anchor{}}},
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
		if err != nil || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSocket == 0 {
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
		path := startWith(t, src, Config{Timeout: time.Second, Write: time.Second, Clients: 1, Refresh: c.refresh, Reader: me})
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
		l, err := Listen(c.path, me)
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
	if _, err := New(nil, &source{}, Config{Timeout: time.Second, Write: time.Second}, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrClients) {
		t.Fatalf("no clients: %v", err)
	}
	if _, err := New(nil, &source{}, Config{Timeout: time.Second, Clients: 1}, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrWrite) {
		t.Fatalf("no write time: %v", err)
	}
}

func TestReaders(t *testing.T) {
	for _, c := range []struct {
		name     string
		reader   uint32
		answered bool
	}{
		{"the configured user", me, true},
		{"another user", me + 1, false},
	} {
		if me == 0 {
			t.Skip("root is always a reader")
		}
		src := &source{st: Status{Height: 7}}
		path := startWith(t, src, Config{Timeout: time.Second, Write: time.Second, Clients: 1, Reader: c.reader})
		b := ask(t, path, nil)
		if (len(b) > 0) != c.answered || !c.answered && src.calls.Load() != 0 {
			t.Fatalf("%s: %q, built %d times", c.name, b, src.calls.Load())
		}
	}
}

func TestReaderNames(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	for _, c := range []struct {
		name, in string
		want     string
		ok       bool
	}{
		{"none is root", "", "0", true},
		{"a uid", "4242", "4242", true},
		{"a name", u.Username, u.Uid, true},
		{"an unknown name", "writ-no-such-user", "", false},
	} {
		uid, err := Reader(c.in)
		if (err == nil) != c.ok || c.ok && strconv.FormatUint(uint64(uid), 10) != c.want {
			t.Fatalf("%s: %d %v", c.name, uid, err)
		}
	}
}

func bigStatus(peers int) Status {
	st := Status{Network: "home", Peers: make([]Peer, peers)}
	for i := range st.Peers {
		st.Peers[i] = Peer{Name: "peer-" + strconv.Itoa(i) + ".home.internal", IPv6: "fd00:1:2:3:4:5:6:7", IPv4: "100.64.100.100", Handshake: 1800000000}
	}
	return st
}

func TestSlowReader(t *testing.T) {
	for _, c := range []struct {
		name           string
		peers          int
		timeout, write time.Duration
	}{
		{"an answer that fits the send buffer", 1000, slow * 20 * time.Second, slow * 10 * time.Second},
		{"an answer beyond any send buffer", 200000 / slow, slow * 20 * time.Second, slow * 100 * time.Millisecond},
		{"the connection ends first", 200000 / slow, slow * 100 * time.Millisecond, slow * 10 * time.Second},
	} {
		src := &source{st: bigStatus(c.peers)}
		path := startWith(t, src, Config{Timeout: c.timeout, Write: c.write, Clients: 1, Reader: me})
		idle, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		at := time.Now()
		for src.calls.Load() == 0 && time.Since(at) < slow*2*time.Second {
			time.Sleep(time.Millisecond)
		}
		var b []byte
		for len(b) == 0 && time.Since(at) < slow*3*time.Second {
			b = ask(t, path, nil)
		}
		idle.Close()
		if len(b) == 0 || time.Since(at) > slow*3*time.Second {
			t.Fatalf("%s: the slot of a caller that does not read was held %v", c.name, time.Since(at))
		}
	}
}

func TestAnchorsFromTries(t *testing.T) {
	tries := []gate.Try{{Name: "https://a", At: 20, OK: 20, Code: gate.CodeOK}, {Name: "https://b", At: 21, OK: 5, Code: gate.CodeHTTP, Status: 503, Fails: 3},
		{Name: "https://c"}, {Name: "https://d", At: 22, Code: gate.CodeAhead}}
	got := Anchors(tries)
	want := []Anchor{{URL: "https://a", LastTry: 20, LastOK: 20}, {URL: "https://b", LastTry: 21, LastOK: 5, Error: "http 503", Fails: 3},
		{URL: "https://c"}, {URL: "https://d", LastTry: 22, Error: "ahead"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
}

func TestStartingThenSet(t *testing.T) {
	starting := NewStarting("v")
	path := filepath.Join(dir(t), "status.sock")
	l, err := Listen(path, me)
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(l, starting, Config{Timeout: time.Second, Write: time.Second, Clients: 1, Refresh: time.Hour, Reader: me}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	go s.Serve()
	read := func() Status {
		var got Status
		if err := json.Unmarshal(ask(t, path, nil), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := read(); got.Code != CodeStarting || got.Version != "v" || got.Error != "" {
		t.Fatalf("before the snapshot: %+v", got)
	}
	s.Set(starting)
	starting.Waiting(true, errors.Join(errors.New("no anchor gave a snapshot"), errors.New("dial tcp: connection refused")))
	if got := read(); got.Code != CodeSnapshot || got.Error != "no anchor gave a snapshot" {
		t.Fatalf("waiting for a snapshot: %+v", got)
	}
	starting.Waiting(false, nil)
	s.Set(&source{st: Status{Network: "home", Height: 7}})
	if got := read(); got.Code != "" || got.Height != 7 || got.Network != "home" {
		t.Fatalf("after the agent opened: %+v", got)
	}
}
