//go:build linux || darwin

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/crn4/writ/agent/bound"
	"github.com/crn4/writ/agent/clientroute"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/forwarding"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/netcfg"
	"github.com/crn4/writ/agent/netwatch"
	"github.com/crn4/writ/agent/privsep"
	"github.com/crn4/writ/agent/run"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/params"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	tunFD     = 3
	privsepFD = 4
	routesFD  = 5
)

var (
	errNotRoot = errors.New("run starts as root and drops to the configured user")
	errNoUser  = errors.New("config: user is required to run")
	errRoot    = errors.New("the child must not run as root")
	errNobody  = errors.New("the child needs a dedicated user, not nobody")
)

func lookup(name string) (uint32, uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, fmt.Errorf("user %s: unusable ids", name)
	}
	if uid == 65534 || u.Username == "nobody" {
		return 0, 0, errNobody
	}
	return uint32(uid), uint32(gid), nil
}

func serve(cfg *config.Config, path string, child []string) error {
	if os.Geteuid() != 0 {
		return errNotRoot
	}
	if cfg.User == "" {
		return errNoUser
	}
	uid, gid, err := lookup(cfg.User)
	if err != nil {
		return err
	}
	if err := owned(path, 0); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	if err := owned(cfg.Dir, uid); err != nil {
		return fmt.Errorf("dir: %w", err)
	}
	g, err := run.Genesis(cfg.Genesis)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err == nil {
		path, err = filepath.Abs(path)
	}
	if err != nil {
		return err
	}
	lock, err := lockInstance(cfg.Routes.Lock, time.Duration(cfg.Routes.LockWait))
	if err != nil {
		return err
	}
	defer lock.Close()
	h := &hangup{}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for range hup {
			h.kick()
		}
	}()
	unpid, err := writePid(cfg.Routes.Pid)
	if err != nil {
		return err
	}
	defer unpid()
	rt := newParentRoutes(cfg, uid, g.Params.NetworkPrefix)
	defer clientroute.Refresh(&clientroute.Want{})
	if err := rt.start(); err != nil {
		return fmt.Errorf("routes: %w", err)
	}
	return supervise(cfg, uid, gid, g.Params, exe, append(child, "-config", path), rt, h)
}

type hangup struct {
	p       atomic.Pointer[privsep.Parent]
	pending atomic.Bool
}

func (h *hangup) kick() {
	h.pending.Store(true)
	if p := h.p.Load(); p != nil {
		p.Kick()
	}
}

func (h *hangup) attach(p *privsep.Parent) {
	h.p.Store(p)
	if h.pending.Load() {
		p.Kick()
	}
}

type integrator interface {
	Integrate(served []netip.Addr) error
	Refresh() error
	SetExit(on bool) error
	Close() error
}

func supervise(cfg *config.Config, uid, gid uint32, p params.Params, exe string, args []string, rt *parentRoutes, h *hangup) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	td, err := tun.CreateTUN(cfg.Tunnel.Interface, cfg.Tunnel.MTU)
	if err != nil {
		return err
	}
	name, err := td.Name()
	if err == nil {
		err = netcfg.Up(name)
	}
	if err == nil {
		err = rt.link(name)
	}
	if err != nil {
		td.Close()
		return err
	}
	ops, res := parentOps(cfg, name, p.NetworkName.Bytes())
	if res != nil {
		rt.resolver = res.SetExit
		rt.resolver(rt.want.Exit)
	}
	ops.Pinned, ops.Reload, ops.Tick = rt.pinned, rt.reload, rt.tick
	if bound.Needed {
		ops.Bound, ops.Child, rt.confirms = rt.bound, rt.child, true
	}
	if ops.Every <= 0 {
		ops.Every = time.Duration(cfg.DNS.Refresh)
	}
	if res != nil {
		defer func() {
			if err := res.Close(); err != nil {
				fmt.Fprintln(os.Stderr, "writ-agent: DNS integration not removed:", err)
			}
		}()
	}
	ps, err := privsep.NewParent(name, p.NetworkPrefix, ops)
	if err != nil {
		td.Close()
		return err
	}
	h.attach(ps)
	watchCtx, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	if changes, err := netwatch.Watch(watchCtx); err == nil {
		go afterSettle(watchCtx, changes, time.Duration(cfg.Routes.Settle), ps.Nudge)
	}
	if cfg.Gateway.Enabled {
		fw, err := forwarding.Install(&forwarding.Config{Interface: name, Network: p.NetworkPrefix, MTU: cfg.Tunnel.MTU, SNAT: cfg.Gateway.SNAT, Mark: cfg.Gateway.Mark},
			cfg.Gateway.State, time.Duration(cfg.Gateway.Timeout))
		if err != nil {
			td.Close()
			return fmt.Errorf("gateway: %w", err)
		}
		defer func() {
			if err := fw.Remove(); err != nil {
				fmt.Fprintln(os.Stderr, "writ-agent: gateway not removed:", err)
			}
		}()
	}
	parent, child, err := privsep.Pair()
	if err != nil {
		td.Close()
		return err
	}
	defer parent.Close()
	notifyR, notifyW, err := os.Pipe()
	if err != nil {
		child.Close()
		td.Close()
		return err
	}
	defer notifyW.Close()
	rt.notify = int(notifyW.Fd())
	if err := unix.SetNonblock(rt.notify, true); err != nil {
		notifyR.Close()
		child.Close()
		td.Close()
		return err
	}
	cmd, err := privsep.Spawn(exe, args, uid, gid, td.File(), child, notifyR)
	notifyR.Close()
	child.Close()
	td.Close()
	if err != nil {
		return err
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sig)
	go func() {
		for s := range sig {
			cmd.Process.Signal(s)
		}
	}()
	served := make(chan struct{})
	go func() {
		defer close(served)
		if err := ps.Serve(parent); !errors.Is(err, net.ErrClosed) {
			fmt.Fprintln(os.Stderr, "writ-agent: address requests:", err)
			cmd.Process.Signal(syscall.SIGTERM)
		}
	}()
	err = cmd.Wait()
	parent.Close()
	<-served
	return err
}

func parentOps(cfg *config.Config, ifname string, label []byte) (privsep.Ops, integrator) {
	ops := privsep.Ops{Add: netcfg.Add}
	if !cfg.DNS.Enabled {
		return ops, nil
	}
	port := cfg.DNS.Port
	ops.Listen = func(a netip.Addr) (*os.File, *os.File, error) { return netcfg.Listen(a, port) }
	res, err := newIntegrator(&cfg.DNS, ifname, label)
	if err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: DNS not integrated:", err)
		return ops, nil
	}
	var last string
	report := func(err error) error {
		text := ""
		if err != nil {
			text = err.Error()
		}
		if text != last {
			fmt.Fprintln(os.Stderr, "writ-agent: DNS integration:", cmp.Or(text, "done"))
			last = text
		}
		return err
	}
	ops.Integrate = func(served []netip.Addr) error { return report(res.Integrate(served)) }
	ops.Refresh = func() error { return report(res.Refresh()) }
	ops.Every = time.Duration(cfg.DNS.Refresh)
	return ops, res
}

func announced(f *os.File, changed func(epoch byte)) {
	defer f.Close()
	buf := make([]byte, 64)
	for {
		n, err := f.Read(buf)
		if n > 0 {
			changed(buf[n-1])
		}
		if err != nil {
			return
		}
	}
}

var errOwner = errors.New("must belong to its user and be writable by no one else")

func owned(path string, uid uint32) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || info.Mode()&os.ModeSymlink != 0 || st.Uid != uid || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s %w", path, errOwner)
	}
	return nil
}

type runner interface {
	Run(ctx context.Context) error
}

func childMain(cfg *config.Config) error {
	return inChild(cfg, cfg.Keys(), func(k *keys.Keys, td tun.Device, parent *privsep.Client, log *slog.Logger) (runner, error) {
		a, err := run.Open(*cfg, k, td, newBind(&cfg.Tunnel), log, parent)
		if err == nil {
			go announced(os.NewFile(routesFD, "routes"), a.RoutesChanged)
		}
		return a, err
	})
}

func memberChild(cfg *config.Config, keyPath string, d *delegation.Delegation) error {
	return inChild(cfg, keyPath, func(k *keys.Keys, td tun.Device, parent *privsep.Client, log *slog.Logger) (runner, error) {
		os.NewFile(routesFD, "routes").Close()
		return run.OpenMember(*cfg, k, d, td, newBind(&cfg.Tunnel), log, parent)
	})
}

func inChild(cfg *config.Config, keyPath string, open func(*keys.Keys, tun.Device, *privsep.Client, *slog.Logger) (runner, error)) error {
	signal.Ignore(syscall.SIGHUP)
	if os.Geteuid() == 0 {
		return errRoot
	}
	if err := noNewPrivileges(); err != nil {
		return err
	}
	td, err := childTUN()
	if err != nil {
		return err
	}
	parent, err := privsep.NewClient(os.NewFile(privsepFD, "privsep"), time.Duration(cfg.Privsep.Timeout))
	if err != nil {
		td.Close()
		return err
	}
	defer parent.Close()
	k, err := keys.Load(keyPath)
	if err != nil {
		td.Close()
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	privsep.Orphaned(time.Second, stop)
	a, err := open(k, td, parent, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if err != nil {
		td.Close()
		return err
	}
	if err := a.Run(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

func afterSettle(ctx context.Context, changes <-chan struct{}, settle time.Duration, then func()) {
	t := time.NewTimer(settle)
	t.Stop()
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-changes:
			if !ok {
				return
			}
			t.Reset(settle)
		case <-t.C:
			then()
		}
	}
}
