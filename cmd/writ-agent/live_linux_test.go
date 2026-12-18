//go:build live

package main

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const (
	liveInterface = "writ0"
	liveV4Shown   = "100.64.0.7/10"
)

func cleanDescriptors() error {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	open := map[int]string{}
	var targets []string
	for _, e := range entries {
		n, _ := strconv.Atoi(e.Name())
		target, err := os.Readlink("/proc/self/fd/" + e.Name())
		if err != nil || strings.HasPrefix(target, "/proc/") || strings.HasPrefix(target, "anon_inode:") || strings.HasPrefix(target, "/sys/fs/cgroup/") {
			continue
		}
		open[n] = target
		targets = append(targets, e.Name()+"="+target)
	}
	slices.Sort(targets)
	socket := func(s string) bool { return strings.HasPrefix(s, "socket:") }
	want := []struct {
		fd   int
		role string
		ok   func(string) bool
	}{
		{0, "stdin", func(string) bool { return true }},
		{1, "stdout", func(string) bool { return true }},
		{2, "stderr", func(string) bool { return true }},
		{tunFD, "the TUN device", func(s string) bool { return s == "/dev/net/tun" }},
		{privsepFD, "the privsep socket", socket},
		{routesFD, "the routes pipe", func(s string) bool { return strings.HasPrefix(s, "pipe:") }},
		{statusFD, "the status socket or " + os.DevNull, func(s string) bool { return socket(s) || s == os.DevNull }},
	}
	if len(open) != len(want) {
		return fmt.Errorf("inherited descriptors %v, want only %d", targets, len(want))
	}
	for _, w := range want {
		if t, ok := open[w.fd]; !ok || !w.ok(t) {
			return fmt.Errorf("descriptor %d is not %s: inherited %v", w.fd, w.role, targets)
		}
	}
	return nil
}

func noNewPrivsSet() bool {
	status, err := os.ReadFile("/proc/self/status")
	return err == nil && bytes.Contains(status, []byte("NoNewPrivs:\t1"))
}

func checkRoutes(t *testing.T, name string) {
	v6, err := os.ReadFile("/proc/net/ipv6_route")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, line := range strings.Split(string(v6), "\n") {
		f := strings.Fields(line)
		if len(f) == 10 && f[0] == "fd112233445500000000000000000000" && f[1] == "30" && f[9] == name {
			found = true
		}
	}
	if !found {
		t.Fatalf("no /48 route through %s:\n%s", name, v6)
	}
	v4, err := os.ReadFile("/proc/net/route")
	if err != nil {
		t.Fatal(err)
	}
	found = false
	for _, line := range strings.Split(string(v4), "\n") {
		f := strings.Fields(line)
		if len(f) > 7 && f[0] == name && f[1] == "00004064" && f[7] == "0000C0FF" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no 100.64.0.0/10 route through %s:\n%s", name, v4)
	}
}

func child(t *testing.T) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		if b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline"); err == nil && bytes.Contains(b, []byte("live-child")) {
			return pid
		}
	}
	t.Fatal("no child")
	return 0
}

func childUID(t *testing.T, pid int) uint32 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) == 5 && f[0] == "Uid:" && f[1] == f[2] && f[2] == f[3] && f[3] == f[4] {
			uid, _ := strconv.ParseUint(f[1], 10, 32)
			return uint32(uid)
		}
	}
	t.Fatal("no uid")
	return 0
}

func checkResolver(*testing.T, bool) {}

func resolverSet() bool { return true }

func liveDNS() []netip.AddrPort {
	return []netip.AddrPort{netip.AddrPortFrom(liveV6, 53), netip.AddrPortFrom(liveV4, 53)}
}
