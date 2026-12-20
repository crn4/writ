//go:build unix && !solaris && !aix

package proctest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

const hammerEnv = "WRIT_PROCTEST_HAMMER"

func files(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestAReleasedPortLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	l, ok := lockIn(dir, "20001")
	if !ok {
		t.Fatal("a free port not locked")
	}
	if again, ok := lockIn(dir, "20001"); ok {
		again.Close()
		t.Fatal("a held port locked twice")
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got := files(t, dir); len(got) != 0 {
		t.Fatalf("files after the release: %v", got)
	}
	l, ok = lockIn(dir, "20001")
	if !ok {
		t.Fatal("a released port not locked again")
	}
	l.Close()
}

func TestFreeBaseLeavesNoFiles(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Run("held", func(t *testing.T) {
		FreeBase(t, 3)
		if got := files(t, portDir()); len(got) != 3 {
			t.Fatalf("files while three ports are held: %v", got)
		}
	})
	if got := files(t, filepath.Join(tmp, filepath.Base(portDir()))); len(got) != 0 {
		t.Fatalf("files after the ports are released: %v", got)
	}
}

func TestSweepRemovesOnlyFreeLocks(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"20002", "20004", "notes"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "notes"), filepath.Join(dir, "20005")); err != nil {
		t.Fatal(err)
	}
	held, ok := lockIn(dir, "20003")
	if !ok {
		t.Fatal("a free port not locked")
	}
	defer held.Close()
	sweep(dir)
	got := files(t, dir)
	if fmt.Sprint(got) != "[20003 20005 notes]" {
		t.Fatalf("after the sweep: %v", got)
	}
}

func TestPortLockHelper(t *testing.T) {
	dir := os.Getenv(hammerEnv)
	if dir == "" {
		t.Skip("run by TestOnePortHeldByOneProcessAtATime")
	}
	var wg sync.WaitGroup
	var held atomic.Int64
	errs := make(chan error, 2)
	for range 2 {
		wg.Go(func() {
			for range 400 {
				l, ok := lockIn(dir, "20000")
				if !ok {
					continue
				}
				f, err := os.OpenFile(filepath.Join(dir, "holder"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
				if err != nil {
					l.Close()
					errs <- fmt.Errorf("two holders of one port: %w", err)
					return
				}
				f.Close()
				os.Remove(filepath.Join(dir, "holder"))
				l.Close()
				held.Add(1)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	fmt.Printf("held=%d\n", held.Load())
}

func TestOnePortHeldByOneProcessAtATime(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmds := make([]*exec.Cmd, 4)
	outs := make([]*bytes.Buffer, len(cmds))
	for i := range cmds {
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPortLockHelper$", "-test.count=1")
		Child(cmd)
		cmd.Env = append(cmd.Env, hammerEnv+"="+dir, "GOMAXPROCS=1")
		if cmd.SysProcAttr == nil {
			cmd.SysProcAttr = &syscall.SysProcAttr{}
		}
		cmd.SysProcAttr.Setpgid = true
		outs[i] = &bytes.Buffer{}
		cmd.Stdout, cmd.Stderr = outs[i], outs[i]
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pid := cmd.Process.Pid
		cmds[i] = cmd
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				syscall.Kill(-pid, syscall.SIGKILL)
			}
		})
	}
	for i, c := range cmds {
		err := c.Wait()
		m := regexp.MustCompile(`(?m)^held=([0-9]+)$`).FindStringSubmatch(outs[i].String())
		if err != nil || m == nil || m[1] == "0" {
			t.Errorf("a process hammering one port: %v\n%s", err, outs[i])
		}
	}
	if got := files(t, dir); len(got) != 0 {
		t.Fatalf("files after every process released the port: %v", got)
	}
}

func TestAPortDirectoryNotOwnedPrivatelyIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		make func(t *testing.T, dir, victim string)
	}{
		{"a symlink", func(t *testing.T, dir, victim string) {
			if err := os.Symlink(victim, dir); err != nil {
				t.Fatal(err)
			}
		}},
		{"open to others", func(t *testing.T, dir, _ string) {
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp, victim := t.TempDir(), t.TempDir()
			t.Setenv("TMPDIR", tmp)
			if err := os.Chmod(victim, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(victim, "20001"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			dir := portDir()
			tc.make(t, dir, victim)
			if err := portDirReady(); !errors.Is(err, errPortDir) {
				t.Fatalf("the directory check: %v", err)
			}
			if l, ok := lockPort(20001); ok {
				l.Close()
				t.Fatal("a port locked in a directory that is not private")
			}
			if l, ok := lockPort(20002); ok {
				l.Close()
				t.Fatal("a port locked in a directory that is not private")
			}
			if _, err := os.Stat(filepath.Join(victim, "20001")); err != nil {
				t.Fatalf("a file behind the directory was removed: %v", err)
			}
			if got := files(t, victim); len(got) != 1 {
				t.Fatalf("files behind the directory: %v", got)
			}
		})
	}
}

func TestAPortDirectoryOfAnotherUserIsRefused(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ports")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := ownDir(dir, os.Getuid()); err != nil {
		t.Fatalf("a private directory of this user: %v", err)
	}
	if err := ownDir(dir, os.Getuid()+1); !errors.Is(err, errPortDir) {
		t.Fatalf("a directory of another user: %v", err)
	}
}

func TestTheFirstLockSweepsFreeLocks(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	swept = sync.Once{}
	dir := portDir()
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "20007"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l, ok := lockPort(20008)
	if !ok {
		t.Fatal("a free port not locked")
	}
	defer l.Close()
	if got := files(t, dir); fmt.Sprint(got) != "[20008]" {
		t.Fatalf("after the first lock: %v", got)
	}
}

func TestASecondCloseLeavesTheNextHolder(t *testing.T) {
	dir := t.TempDir()
	first, ok := lockIn(dir, "20009")
	if !ok {
		t.Fatal("a free port not locked")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	next, ok := lockIn(dir, "20009")
	if !ok {
		t.Fatal("a released port not locked again")
	}
	defer next.Close()
	if err := first.Close(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("a second close: %v", err)
	}
	if got := files(t, dir); fmt.Sprint(got) != "[20009]" {
		t.Fatalf("after a second close: %v", got)
	}
	if again, ok := lockIn(dir, "20009"); ok {
		again.Close()
		t.Fatal("a port held by the next holder locked again after a second close")
	}
}

type fatalTB struct {
	testing.TB
	msg string
}

func (f *fatalTB) Helper() {}

func (f *fatalTB) Fatalf(format string, args ...any) {
	f.msg = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func (f *fatalTB) Fatal(args ...any) {
	f.msg = fmt.Sprint(args...)
	runtime.Goexit()
}

func TestFreeBaseNamesABadPortDirectory(t *testing.T) {
	tmp, victim := t.TempDir(), t.TempDir()
	t.Setenv("TMPDIR", tmp)
	if err := os.Symlink(victim, portDir()); err != nil {
		t.Fatal(err)
	}
	f := &fatalTB{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		FreeBase(f, 1)
	}()
	<-done
	if !strings.Contains(f.msg, errPortDir.Error()) || !strings.Contains(f.msg, portDir()) {
		t.Fatalf("FreeBase with a bad port directory: %q", f.msg)
	}
}
