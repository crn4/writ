//go:build live && (linux || darwin)

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/privsep"
	"github.com/crn4/writ/params"
)

var (
	livePrefix = params.ULA{0xfd, 0x11, 0x22, 0x33, 0x44, 0x55}
	liveV6     = netip.MustParseAddr("fd11:2233:4455:1::7")
	liveV4     = netip.MustParseAddr("100.64.0.7")
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "live-child" {
		if err := liveChild(); err != nil {
			fmt.Fprintln(os.Stderr, "live child:", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func liveChild() error {
	if os.Geteuid() == 0 || os.Getuid() == 0 || os.Getegid() == 0 {
		return errors.New("running as root")
	}
	if gs, err := os.Getgroups(); err != nil || slices.ContainsFunc(gs, func(g int) bool { return g != os.Getegid() }) {
		return fmt.Errorf("supplementary groups %v %v", gs, err)
	}
	if err := cleanDescriptors(); err != nil {
		return err
	}
	if err := noNewPrivileges(); err != nil {
		return err
	}
	if !noNewPrivsSet() {
		return errors.New("no_new_privs not set")
	}
	td, err := childTUN()
	if err != nil {
		return err
	}
	if name, err := td.Name(); err != nil || !strings.HasPrefix(name, liveInterface) {
		return fmt.Errorf("tun %q %v", name, err)
	}
	c, err := privsep.NewClient(os.NewFile(privsepFD, "privsep"), 5*time.Second)
	if err != nil {
		return err
	}
	for _, bad := range []string{"fd11:2233:4466::1", "10.0.0.1", "192.168.1.1", "2001:db8::1"} {
		if err := c.Address(netip.MustParseAddr(bad)); !errors.Is(err, privsep.ErrRefused) {
			return fmt.Errorf("the parent configured %s: %v", bad, err)
		}
	}
	for _, a := range []netip.Addr{liveV6, liveV4} {
		if err := c.Address(a); err != nil {
			return fmt.Errorf("own address %s: %w", a, err)
		}
	}
	if err := c.Address(netip.MustParseAddr("fd11:2233:4455:1::8")); !errors.Is(err, privsep.ErrRefused) {
		return fmt.Errorf("the parent changed the address: %v", err)
	}
	served := liveDNS()
	files, err := c.DNS()
	if err != nil || len(files) != 2*len(served) {
		return fmt.Errorf("DNS sockets %d: %v", len(files), err)
	}
	for i, f := range files {
		sa, err := syscall.Getsockname(int(f.Fd()))
		if err != nil {
			return err
		}
		typ, err := syscall.GetsockoptInt(int(f.Fd()), syscall.SOL_SOCKET, syscall.SO_TYPE)
		if err != nil {
			return err
		}
		var got netip.AddrPort
		switch a := sa.(type) {
		case *syscall.SockaddrInet6:
			got = netip.AddrPortFrom(netip.AddrFrom16(a.Addr), uint16(a.Port))
		case *syscall.SockaddrInet4:
			got = netip.AddrPortFrom(netip.AddrFrom4(a.Addr), uint16(a.Port))
		}
		wantType := []int{syscall.SOCK_DGRAM, syscall.SOCK_STREAM}[i%2]
		if got != served[i/2] || typ != wantType {
			return fmt.Errorf("DNS socket %d on %v type %d", i, got, typ)
		}
		f.Close()
	}
	if _, err := c.DNS(); !errors.Is(err, privsep.ErrRefused) {
		return fmt.Errorf("DNS sockets twice: %v", err)
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM)
	<-sig
	return td.Close()
}

func liveConfig() *config.Config {
	c := config.Default()
	c.Tunnel.Interface = liveInterface
	return &c
}

func liveSupervise(t *testing.T, uid, gid uint32) error {
	c := liveConfig()
	status, err := statusFile("", "", false)
	if err != nil {
		return err
	}
	return supervise(c, uid, gid, liveParams(), exe(t), []string{"live-child"}, newParentRoutes(c, uid, livePrefix), &hangup{}, status)
}

func liveParams() params.Params {
	p := params.Default()
	p.NetworkPrefix, p.NetworkName = livePrefix, params.MustLabel("writlive")
	return p
}

func liveIDs(t *testing.T) (uint32, uint32) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	name := os.Getenv("LIVE_USER")
	if name == "" {
		name = "writ"
	}
	u, err := user.Lookup(name)
	if err != nil {
		t.Skipf("needs a user %s: %v", name, err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	return uint32(uid), uint32(gid)
}

func exe(t *testing.T) string {
	p, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func configured(t *testing.T) string {
	ifcs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifc := range ifcs {
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		var have []string
		for _, a := range addrs {
			have = append(have, a.String())
		}
		if slices.Contains(have, "fd11:2233:4455:1::7/48") && slices.Contains(have, liveV4Shown) && ifc.Flags&net.FlagUp != 0 {
			return ifc.Name
		}
	}
	return ""
}

func gone(name string) bool {
	_, err := net.InterfaceByName(name)
	return err != nil
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for start := time.Now(); !ok(); time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal(what)
		}
	}
}

func TestLiveSupervise(t *testing.T) {
	uid, gid := liveIDs(t)
	done := make(chan error, 1)
	go func() { done <- liveSupervise(t, uid, gid) }()
	var name string
	until(t, "the interface was not configured", func() bool { name = configured(t); return name != "" })
	checkRoutes(t, name)
	until(t, "the resolver was not set", func() bool { return resolverSet() })
	checkResolver(t, true)
	if got := childUID(t, child(t)); got != uid {
		t.Fatalf("the child runs as uid %d, want %d", got, uid)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("supervise: %v", err)
	}
	until(t, "the interface outlived the child", func() bool { return gone(name) })
	checkResolver(t, false)
}

func TestLiveKilledChild(t *testing.T) {
	uid, gid := liveIDs(t)
	done := make(chan error, 1)
	go func() { done <- liveSupervise(t, uid, gid) }()
	var name string
	until(t, "the interface was not configured", func() bool { name = configured(t); return name != "" })
	if err := syscall.Kill(child(t), syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("a killed child was not reported")
	}
	until(t, "the interface outlived the killed child", func() bool { return gone(name) })
}
