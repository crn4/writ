//go:build live

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	osexec "os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	liveInterface = "utun"
	liveV4Shown   = "100.64.0.7/10"
)

func cleanDescriptors() error {
	var open []int
	for fd := range 256 {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil && !kqueue(fd) {
			open = append(open, fd)
		}
	}
	if len(open) != 6 || open[5] != 5 {
		return fmt.Errorf("open descriptors %v", open)
	}
	return nil
}

func kqueue(fd int) bool {
	_, err := unix.Kevent(fd, nil, nil, &unix.Timespec{})
	return err == nil
}

func noNewPrivsSet() bool { return true }

func checkRoutes(t *testing.T, name string) {
	for _, c := range []struct{ family, dst string }{{"inet6", "fd11:2233:4455::/48"}, {"inet", "100.64/10"}} {
		out, err := osexec.Command("/usr/sbin/netstat", "-rn", "-f", c.family).Output()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) >= 4 && f[0] == c.dst && strings.Contains(line, name) {
				found = true
			}
		}
		if !found {
			t.Fatalf("no route %s through %s:\n%s", c.dst, name, out)
		}
	}
}

func child(t *testing.T) int {
	out, err := osexec.Command("/usr/bin/pgrep", "-f", "live-child").Output()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.Fields(string(out))[0])
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

func childUID(t *testing.T, pid int) uint32 {
	out, err := osexec.Command("/bin/ps", "-o", "uid=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		t.Fatal(err)
	}
	uid, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 32)
	if err != nil {
		t.Fatal(err)
	}
	return uint32(uid)
}

func checkResolver(t *testing.T, running bool) {
	t.Helper()
	b, err := os.ReadFile("/etc/resolver/writlive.internal")
	switch {
	case running && (err != nil || string(b) != "nameserver 127.0.0.1\nport 54\n"):
		t.Fatalf("resolver file: %q %v", b, err)
	case !running && !errors.Is(err, os.ErrNotExist):
		t.Fatalf("the resolver file outlived the agent: %v", err)
	}
}

func liveDNS() []netip.AddrPort { return []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:54")} }

func resolverSet() bool {
	_, err := os.Stat("/etc/resolver/writlive.internal")
	return err == nil
}
