package control

import (
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type handler struct{ signed []byte }

func (h *handler) Status() Status {
	return Status{Node: "n", Height: 7, Fresh: true, Up: true, Peers: 2}
}

func (h *handler) Sign(draft []byte) ([]byte, error) {
	if bytes.Equal(draft, []byte("foreign")) {
		return nil, errors.New("not this node's operation")
	}
	h.signed = draft
	return append([]byte("signed:"), draft...), nil
}

func serve(t *testing.T, allowed func(uint32) bool) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "wc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "s")
	s, err := Listen(path, &handler{}, allowed, time.Second, 2, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	go s.Serve()
	return path
}

func own(uid uint32) bool { return uid == uint32(os.Getuid()) }

func TestStatusAndSign(t *testing.T) {
	path := serve(t, own)
	s, err := GetStatus(path, time.Second)
	if err != nil || s.Height != 7 || !s.Fresh || s.Peers != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	b, err := Sign(path, []byte("draft"), time.Second)
	if err != nil || string(b) != "signed:draft" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := Sign(path, []byte("foreign"), time.Second); !errors.Is(err, ErrFailed) || !strings.Contains(err.Error(), "not this node") {
		t.Fatalf("got %v", err)
	}
	if _, err := Call(path, 9, nil, time.Second); !errors.Is(err, ErrFailed) {
		t.Fatalf("unknown command: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode %v %v", info.Mode(), err)
	}
}

func TestRefusesOtherCallers(t *testing.T) {
	var seen uint32
	path := serve(t, func(uid uint32) bool { seen = uid; return false })
	if _, err := GetStatus(path, time.Second); !errors.Is(err, ErrFailed) || !strings.Contains(err.Error(), ErrRefused.Error()) {
		t.Fatalf("got %v", err)
	}
	if seen != uint32(os.Getuid()) {
		t.Fatalf("peer uid %d, want %d", seen, os.Getuid())
	}
}

func TestRefusesLongMessages(t *testing.T) {
	path := serve(t, own)
	if _, err := Sign(path, make([]byte, maxMessage+1), time.Second); !errors.Is(err, ErrTooLong) {
		t.Fatalf("got %v", err)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte{CmdSign, 0xff, 0xff, 0xff, 0xff})
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, err := c.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("an oversized frame was not dropped at once: %d %v", n, err)
	}
}

func TestListenRefusesNonSocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "wc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(path, &handler{}, own, time.Second, 2, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrSocket) {
		t.Fatalf("got %v", err)
	}
}

func TestListenRefusesSharedDirectory(t *testing.T) {
	dir, err := os.MkdirTemp("", "wc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Listen(filepath.Join(dir, "s"), &handler{}, own, time.Second, 2, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrDir) {
		t.Fatalf("got %v", err)
	}
	if _, err := Listen(filepath.Join(dir, "s"), &handler{}, own, time.Second, 0, slog.New(slog.DiscardHandler)); !errors.Is(err, ErrClients) {
		t.Fatalf("got %v", err)
	}
	private, err := os.MkdirTemp("", "wc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(private)
	link := filepath.Join(dir, "link")
	if err := os.Symlink(private, link); err != nil {
		t.Fatal(err)
	}
	s, err := Listen(filepath.Join(link, "s"), &handler{}, own, time.Second, 2, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("a socket under a symlink to a private directory: %v", err)
	}
	s.Close()
}

func TestClientsAreCapped(t *testing.T) {
	path := serve(t, own)
	var held []net.Conn
	for range 2 {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		held = append(held, c)
	}
	time.Sleep(50 * time.Millisecond)
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("a third client was served: %v", err)
	}
	for _, h := range held {
		h.Close()
	}
	within := time.Now().Add(2 * time.Second)
	for {
		if _, err := GetStatus(path, time.Second); err == nil {
			break
		}
		if time.Now().After(within) {
			t.Fatal("slots not freed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

type writes struct{ sizes []int }

func (w *writes) Write(b []byte) (int, error) {
	w.sizes = append(w.sizes, len(b))
	return len(b), nil
}

func TestOneWritePerMessage(t *testing.T) {
	for _, n := range []int{0, 1, 5, 4096, maxMessage} {
		var w writes
		if err := reply(&w, CmdStatus, make([]byte, n)); err != nil || len(w.sizes) != 1 || w.sizes[0] != 5+n {
			t.Fatalf("payload %d: writes %v %v", n, w.sizes, err)
		}
	}
}

func TestEmptyCallToAServerThatAnswersAndCloses(t *testing.T) {
	dir, err := os.MkdirTemp("", "wc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.AcceptUnix()
			if err != nil {
				return
			}
			var h [5]byte
			io.ReadFull(c, h[:])
			reply(c, okReply, []byte("{}"))
			c.Close()
		}
	}()
	for i := range 200 {
		if b, err := Call(path, CmdStatus, nil, time.Second); err != nil || string(b) != "{}" {
			t.Fatalf("call %d: %q %v", i, b, err)
		}
	}
}
