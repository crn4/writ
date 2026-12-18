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
	var null unix.Stat_t
	if err := unix.Stat(os.DevNull, &null); err != nil {
		return err
	}
	open := map[int]unix.Stat_t{}
	var found []string
	for fd := range 256 {
		if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || kqueue(fd) {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return fmt.Errorf("descriptor %d is open but of no known type: %v", fd, err)
		}
		open[fd] = st
		found = append(found, fmt.Sprintf("%d=%#o", fd, st.Mode&unix.S_IFMT))
	}
	kind := func(want uint16) func(unix.Stat_t) bool {
		return func(st unix.Stat_t) bool { return st.Mode&unix.S_IFMT == want }
	}
	anything := func(unix.Stat_t) bool { return true }
	devNull := func(st unix.Stat_t) bool { return st.Mode&unix.S_IFMT == unix.S_IFCHR && st.Rdev == null.Rdev }
	want := []struct {
		fd   int
		role string
		ok   func(unix.Stat_t) bool
	}{
		{0, "stdin", anything},
		{1, "stdout", anything},
		{2, "stderr", anything},
		{tunFD, "the utun socket", kind(unix.S_IFSOCK)},
		{privsepFD, "the privsep socket", kind(unix.S_IFSOCK)},
		{routesFD, "the routes pipe", kind(unix.S_IFIFO)},
		{statusFD, "the status socket or " + os.DevNull, func(st unix.Stat_t) bool { return kind(unix.S_IFSOCK)(st) || devNull(st) }},
	}
	if len(open) != len(want) {
		return fmt.Errorf("open descriptors %v, want only %d", found, len(want))
	}
	for _, w := range want {
		if st, ok := open[w.fd]; !ok || !w.ok(st) {
			return fmt.Errorf("descriptor %d is not %s: open %v", w.fd, w.role, found)
		}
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
