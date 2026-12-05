//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/dataplane"
	"golang.org/x/sys/unix"

	"github.com/crn4/writ/agent/clientroute"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/params"
)

func TestParentAcceptsOnlyTheCurrentEpoch(t *testing.T) {
	r := &parentRoutes{epoch: 6}
	for _, c := range []struct {
		name  string
		on    bool
		epoch byte
		bound bool
		want  bool
	}{
		{"current", true, 6, false, true},
		{"from before the last reload", true, 5, false, false},
		{"unchanged", true, 6, true, false},
		{"unbound now", false, 6, true, true},
		{"unbound at any epoch", false, 2, true, true},
	} {
		r.want.Bound = c.bound
		if got := r.accepts(c.on, c.epoch); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestStartGoesOnOnlyWithoutTheHook(t *testing.T) {
	other := errors.New("pfctl failed")
	for _, c := range []struct {
		name string
		err  error
		want bool
	}{
		{"hook", clientroute.ErrNotHooked, true},
		{"hook twice", errors.Join(clientroute.ErrNotHooked, errors.Join(nil, clientroute.ErrNotHooked)), true},
		{"hook and a failure", errors.Join(clientroute.ErrNotHooked, other), false},
		{"failure", other, false},
		{"none", nil, false},
	} {
		if got := only(c.err, clientroute.ErrNotHooked); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestExitRefusedOnMac(t *testing.T) {
	cfg := config.Default()
	cfg.Exit.Resolvers = []string{"9.9.9.9"}
	err := checkExit(&cfg, params.ULA{0xfd})
	if runtime.GOOS == "darwin" && !errors.Is(err, errExitMac) {
		t.Fatalf("exit on macOS without the NetworkExtension build: %v", err)
	}
	if runtime.GOOS == "linux" && err != nil {
		t.Fatalf("exit on Linux: %v", err)
	}
}

func TestParentDecisions(t *testing.T) {
	pfx := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	for _, c := range []struct {
		name string
		r    parentRoutes
		want bool
	}{
		{"waiting for the child", parentRoutes{confirms: true, known: true, want: clientroute.Want{Prefixes: pfx}}, true},
		{"confirmed", parentRoutes{confirms: true, known: true, want: clientroute.Want{Prefixes: pfx, Bound: true}}, false},
		{"no routes", parentRoutes{confirms: true, known: true}, false},
		{"choice unknown", parentRoutes{confirms: true, want: clientroute.Want{Prefixes: pfx}}, false},
		{"no confirmations on this system", parentRoutes{known: true, want: clientroute.Want{Prefixes: pfx}}, false},
	} {
		if got := c.r.unconfirmed(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	for err, want := range map[error]bool{errGatewayRoutes: true, errExitResolvers: true, errExitMac: true, errExitSystem: true, errors.New("unreadable"): false} {
		if refused(err) != want {
			t.Errorf("refused(%v) = %v", err, !want)
		}
	}
	if !applied(nil) || !applied(clientroute.ErrNotHooked) || applied(errors.New("netlink")) || applied(errors.Join(clientroute.ErrNotHooked, errors.New("pfctl"))) {
		t.Error("applied")
	}
}

func choice(t *testing.T, gw byte, prefix string) dataplane.Choice {
	p, err := routes.ParsePrefix(prefix)
	if err != nil {
		t.Fatal(err)
	}
	var c dataplane.Choice
	c.Gateway[0] = gw
	c.Prefix = p
	return c
}

func TestFailedReloadKeepsTheChildOnTheOldChoice(t *testing.T) {
	fds := make([]int, 2)
	if err := unix.Pipe(fds); err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	unix.SetNonblock(fds[0], true)
	old := []dataplane.Choice{choice(t, 1, "10.1.0.0/16")}
	next := []dataplane.Choice{choice(t, 1, "10.2.0.0/16")}
	file := old
	var applied [][]netip.Prefix
	fail := false
	r := &parentRoutes{notify: fds[1], conf: &config.Config{},
		read: func() ([]dataplane.Choice, error) { return file, nil },
		kernel: func(_ *clientroute.Config, w *clientroute.Want) error {
			applied = append(applied, slices.Clone(w.Prefixes))
			if fail {
				return errors.New("netlink")
			}
			return nil
		},
		verify: func(*clientroute.Config, *clientroute.Want) error { return nil }}
	if err := r.start(); err != nil {
		t.Fatal(err)
	}
	epoch := r.epoch
	file, fail = next, true
	r.reload()
	buf := make([]byte, 8)
	if n, _ := unix.Read(fds[0], buf); n > 0 {
		t.Fatal("the child was told of a reload the kernel did not take")
	}
	if r.epoch != epoch || len(r.want.Prefixes) != 1 || r.want.Prefixes[0] != netip.MustParsePrefix("10.1.0.0/16") {
		t.Fatalf("after a failed reload: epoch %d want %v", r.epoch, r.want.Prefixes)
	}
	if last := applied[len(applied)-1]; len(last) != 1 || last[0] != netip.MustParsePrefix("10.1.0.0/16") {
		t.Fatalf("the previous choice was not put back: %v", applied)
	}
	fail = false
	r.reload()
	if n, _ := unix.Read(fds[0], buf); n != 1 || buf[0] != r.epoch || r.epoch == epoch {
		t.Fatalf("an applied reload was not announced: %d %v", n, buf[:n])
	}
}

func TestStartRefusesAnInstallTheKernelDoesNotHold(t *testing.T) {
	r := &parentRoutes{notify: -1, conf: &config.Config{},
		read:   func() ([]dataplane.Choice, error) { return []dataplane.Choice{choice(t, 1, "10.1.0.0/16")}, nil },
		kernel: func(*clientroute.Config, *clientroute.Want) error { return nil },
		verify: func(*clientroute.Config, *clientroute.Want) error { return clientroute.ErrNotInstalled }}
	if err := r.start(); !errors.Is(err, clientroute.ErrNotInstalled) {
		t.Fatalf("started over an install the kernel does not hold: %v", err)
	}
}

func TestNudgeAfterTheNetworkSettles(t *testing.T) {
	changes := make(chan struct{}, 1)
	fired := make(chan struct{}, 4)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go afterSettle(ctx, changes, 100*time.Millisecond, func() { fired <- struct{}{} })
	for range 5 {
		changes <- struct{}{}
		time.Sleep(30 * time.Millisecond)
	}
	select {
	case <-fired:
		t.Fatal("nudged while the network was still changing")
	case <-time.After(40 * time.Millisecond):
	}
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("no nudge after the network settled")
	}
	select {
	case <-fired:
		t.Fatal("one burst of changes nudged twice")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestUnlinkReloadsWithoutTheTunnel(t *testing.T) {
	for _, gateway := range []bool{false, true} {
		var got []clientroute.Config
		var links []uint32
		rt := &parentRoutes{known: true, cfg: clientroute.Config{Gateway: true}, want: clientroute.Want{Link: 7},
			kernel: func(c *clientroute.Config, w *clientroute.Want) error {
				got, links = append(got, *c), append(links, w.Link)
				return nil
			}}
		rt.unlink(gateway)
		if len(got) != 1 || got[0].Gateway != gateway || links[0] != 0 {
			t.Fatalf("gateway %v: applied %+v links %v", gateway, got, links)
		}
	}
}
