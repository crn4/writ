//go:build darwin || linux

package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestMain(m *testing.M) {
	if os.Getenv("WRIT_TTY_CHILD") == "1" {
		p, err := typed("me")
		if err != nil {
			fmt.Println("error:", err)
			os.Exit(1)
		}
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		fmt.Printf("passphrase=%s code=%s err=%v\n", p, strings.TrimSpace(line), err)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

type child struct {
	cmd  *exec.Cmd
	out  bytes.Buffer
	done chan error
}

func startChild(t *testing.T, stdin *os.File) *child {
	t.Helper()
	c := &child{cmd: exec.Command(os.Args[0], "-test.run=^$"), done: make(chan error, 1)}
	c.cmd.Env = append(os.Environ(), "WRIT_TTY_CHILD=1")
	c.cmd.Stdin = stdin
	c.cmd.Stdout, c.cmd.Stderr = &c.out, &c.out
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { c.done <- c.cmd.Wait() }()
	return c
}

func (c *child) wait(t *testing.T) (string, error) {
	t.Helper()
	select {
	case err := <-c.done:
		return c.out.String(), err
	case <-time.After(20 * time.Second):
		c.cmd.Process.Kill()
		t.Fatal("the child did not finish")
	}
	return "", nil
}

func echoOff(t *testing.T, master *os.File) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		tio, err := unix.IoctlGetTermios(int(master.Fd()), getTermios)
		if err != nil {
			t.Fatal(err)
		}
		if tio.Lflag&unix.ECHO == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("echo was not turned off for the passphrase")
}

func TestPassphraseFromATerminalOnStdin(t *testing.T) {
	master, slave, err := openPTY()
	if err != nil {
		t.Skip("no pseudo-terminal:", err)
	}
	defer master.Close()
	c := startChild(t, slave)
	slave.Close()
	var mu sync.Mutex
	var seen bytes.Buffer
	go func() {
		buf := make([]byte, 256)
		for {
			n, err := master.Read(buf)
			mu.Lock()
			seen.Write(buf[:n])
			mu.Unlock()
			if err != nil || n == 0 {
				return
			}
		}
	}()
	echoOff(t, master)
	io.WriteString(master, "secrex\bt\r")
	io.WriteString(master, "123456\n")
	out, err := c.wait(t)
	if err != nil || !strings.Contains(out, "passphrase=secret code=123456 err=<nil>") {
		t.Fatalf("%v\n%s", err, out)
	}
	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	shown := seen.String()
	mu.Unlock()
	if !strings.Contains(shown, "passphrase for me: ") || strings.Contains(shown, "secrex") {
		t.Fatalf("the terminal showed %q", shown)
	}
}

func TestPassphraseTerminalClosed(t *testing.T) {
	master, slave, err := openPTY()
	if err != nil {
		t.Skip("no pseudo-terminal:", err)
	}
	c := startChild(t, slave)
	slave.Close()
	echoOff(t, master)
	io.WriteString(master, "sec")
	master.Close()
	start := time.Now()
	out, err := c.wait(t)
	if err == nil || !strings.Contains(out, "error:") || strings.Contains(out, "passphrase=") || time.Since(start) > 5*time.Second {
		t.Fatalf("a closed terminal during the passphrase: %v after %v\n%s", err, time.Since(start), out)
	}
}

func TestPassphraseWithoutATerminal(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	if out, err := startChild(t, null).wait(t); err == nil || !strings.Contains(out, "no terminal for the passphrase of me") {
		t.Fatalf("a passphrase without a terminal: %v\n%s", err, out)
	}
}
