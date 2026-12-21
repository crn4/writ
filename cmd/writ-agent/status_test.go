//go:build linux || darwin

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/statusd"
)

type openedAgent struct {
	ran          bool
	path         string
	closedInTime bool
}

func (a *openedAgent) Run(ctx context.Context) error {
	a.ran = true
	if a.path == "" {
		return nil
	}
	<-ctx.Done()
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		c, err := net.Dial("unix", a.path)
		if err != nil {
			a.closedInTime = true
			return nil
		}
		c.Close()
	}
	return nil
}

func (a *openedAgent) Public() statusd.Status { return statusd.Status{Network: "home", Height: 7} }

func readStatus(t *testing.T, path string) statusd.Status {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	raw, err := io.ReadAll(c)
	var st statusd.Status
	if err != nil || json.Unmarshal(raw, &st) != nil {
		t.Fatalf("%q %v", raw, err)
	}
	return st
}

func TestStatusAnswersWhileOpening(t *testing.T) {
	d, err := os.MkdirTemp("", "ws")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	cfg := config.Default()
	cfg.Status.User = strconv.Itoa(os.Geteuid())
	cfg.Status.Refresh = 0
	path := filepath.Join(d, "status.sock")
	l, err := statusd.Listen(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	waiting, release := make(chan struct{}), make(chan struct{})
	agent := &openedAgent{}
	done := make(chan error, 1)
	var r runner
	go func() {
		var err error
		r, err = openServing(&cfg, l, slog.New(slog.DiscardHandler), func(wait func(bool, error)) (statusRunner, error) {
			wait(true, errors.New("no anchor gave a snapshot"))
			close(waiting)
			<-release
			wait(false, nil)
			return agent, nil
		})
		done <- err
	}()
	<-waiting
	if st := readStatus(t, path); st.Code != statusd.CodeSnapshot || st.Error != "no anchor gave a snapshot" {
		t.Fatalf("while opening: %+v", st)
	}
	if line, ok := startingLine(path, time.Second); !ok || line != "starting: waiting for a snapshot (no anchor gave a snapshot)" {
		t.Fatalf("writ-agent status while opening: %q", line)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if st := readStatus(t, path); st.Code != "" || st.Height != 7 {
		t.Fatalf("after opening: %+v", st)
	}
	if _, ok := startingLine(path, time.Second); ok {
		t.Fatal("a running agent reported as starting")
	}
	agent.path = path
	stopped, stop := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, stop)
	if err := r.Run(stopped); err != nil || !agent.ran || !agent.closedInTime {
		t.Fatalf("run: %v; the status socket closed before the agent stopped: %v", err, agent.closedInTime)
	}
	if _, err := net.Dial("unix", path); err == nil {
		t.Fatal("the status socket still answers after the agent stopped")
	}
}

func TestStatusOpenFails(t *testing.T) {
	d, err := os.MkdirTemp("", "ws")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	cfg := config.Default()
	cfg.Status.User = strconv.Itoa(os.Geteuid())
	path := filepath.Join(d, "status.sock")
	l, err := statusd.Listen(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("no ledger")
	if _, err := openServing(&cfg, l, slog.New(slog.DiscardHandler), func(func(bool, error)) (statusRunner, error) { return nil, failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if _, err := net.Dial("unix", path); err == nil {
		t.Fatal("the status socket still answers after the open failed")
	}
}

func TestStatusCommandWhileStarting(t *testing.T) {
	d, err := os.MkdirTemp("", "ws")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	cfg := config.Default()
	cfg.Control.Socket = filepath.Join(d, "control")
	cfg.Status.Socket = filepath.Join(d, "status")
	l, err := statusd.Listen(cfg.Status.Socket, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	starting := statusd.NewStarting("v")
	starting.Waiting(true, errors.New("no anchor gave a snapshot"))
	srv, err := statusd.New(l, starting, statusd.Config{Timeout: time.Second, Write: time.Second, Clients: 1, Reader: uint32(os.Geteuid())}, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	go srv.Serve()
	var out bytes.Buffer
	if err := status(&cfg, &out); err != nil || out.String() != "starting: waiting for a snapshot (no anchor gave a snapshot)\n" {
		t.Fatalf("%q %v", out.String(), err)
	}
	srv.Close()
	out.Reset()
	if err := status(&cfg, &out); err == nil {
		t.Fatalf("no agent at all reported as %q", out.String())
	}
}

type failingAgent struct{ err error }

func (a failingAgent) Run(context.Context) error { return a.err }
func (failingAgent) Public() statusd.Status      { return statusd.Status{Network: "home", Height: 7} }

func TestStatusClosesWhenTheAgentFails(t *testing.T) {
	d, err := os.MkdirTemp("", "ws")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(d)
	cfg := config.Default()
	cfg.Status.User = strconv.Itoa(os.Geteuid())
	cfg.Status.Refresh = 0
	path := filepath.Join(d, "status.sock")
	l, err := statusd.Listen(path, uint32(os.Geteuid()))
	if err != nil {
		t.Fatal(err)
	}
	failed := errors.New("tunnel")
	r, err := openServing(&cfg, l, slog.New(slog.DiscardHandler), func(func(bool, error)) (statusRunner, error) { return failingAgent{failed}, nil })
	if err != nil {
		t.Fatal(err)
	}
	if st := readStatus(t, path); st.Height != 7 {
		t.Fatalf("before the failure: %+v", st)
	}
	if err := r.Run(context.Background()); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if _, err := net.Dial("unix", path); err == nil {
		t.Fatal("the status socket still answers after the agent failed")
	}
}
