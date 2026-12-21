//go:build linux || darwin

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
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
	"github.com/crn4/writ/agent/buildinfo"
	"github.com/crn4/writ/agent/clientroute"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/netcfg"
	"github.com/crn4/writ/agent/netwatch"
	"github.com/crn4/writ/agent/privsep"
	"github.com/crn4/writ/agent/run"
	"github.com/crn4/writ/agent/statusd"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/params"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	tunFD     = 3
	privsepFD = 4
	routesFD  = 5
	statusFD  = 6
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
	if err := runDirs(cfg); err != nil {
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
	if err := uninstallGateway(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: forwarding of an earlier gateway run not restored:", err)
	}
	if err := rt.start(); err != nil {
		return fmt.Errorf("routes: %w", err)
	}
	status, err := statusFile(cfg.Status.Socket, cfg.Status.User, child[0] == "child")
	if err != nil {
		return err
	}
	defer status.Close()
	if status.Name() != os.DevNull {
		defer os.Remove(cfg.Status.Socket)
	}
	return supervise(cfg, uid, gid, g.Params, exe, append(child, "-config", path), rt, h, status)
}

func statusFile(path, reader string, serves bool) (*os.File, error) {
	if !serves || path == "" {
		return os.Open(os.DevNull)
	}
	uid, err := statusd.Reader(reader)
	var l *net.UnixListener
	if err == nil {
		l, err = statusd.Listen(path, uid)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: no status socket:", err)
		return os.Open(os.DevNull)
	}
	defer l.Close()
	f, err := l.File()
	if err != nil {
		os.Remove(path)
		fmt.Fprintln(os.Stderr, "writ-agent: no status socket:", err)
		return os.Open(os.DevNull)
	}
	return f, nil
}

func statusListener() net.Listener {
	f := os.NewFile(statusFD, "status")
	defer f.Close()
	l, err := net.FileListener(f)
	if err != nil {
		return nil
	}
	return l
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

type gatewayKernel interface {
	Remove() error
	Recheck() (string, error)
	Suspend() (bool, error)
}

var errGatewayUnhooked = errors.New("pf is off or its main ruleset does not evaluate the com.apple/* scrub, nat and filter anchors, or the anchor lacks the gateway rules")

type gatewaySteps struct {
	unread  int
	failed  int
	ready   func() (bool, error)
	install func() (gatewayKernel, error)
	restore func() error
	stopped func(restored bool)
	log     io.Writer
}

func (s *gatewaySteps) start() (gatewayKernel, error) {
	ok, err := s.ready()
	if err == nil && !ok {
		err = errGatewayUnhooked
	}
	var gw gatewayKernel
	if err == nil {
		gw, err = s.install()
	}
	if err != nil {
		s.stopped(s.restore() == nil)
		return nil, err
	}
	return gw, nil
}

func (s *gatewaySteps) stop(gw gatewayKernel) {
	err := gw.Remove()
	if err != nil {
		fmt.Fprintln(s.log, "writ-agent: gateway not removed, its isolation is kept:", err)
	}
	s.stopped(err == nil)
}

func (s *gatewaySteps) tick(gw gatewayKernel) {
	ok, err := s.ready()
	if err != nil {
		if s.failed++; s.failed < s.unread {
			fmt.Fprintln(s.log, "writ-agent: gateway: pf not read, checked again at the next tick:", err)
			return
		}
	} else {
		s.failed = 0
	}
	if err == nil && ok {
		was, err := gw.Recheck()
		if err != nil {
			fmt.Fprintln(s.log, "writ-agent: gateway: forwarding not rechecked:", err)
		} else if was != "" {
			fmt.Fprintf(s.log, "writ-agent: gateway: IPv4 forwarding was %s, turned on again\n", was)
		}
		return
	}
	if err == nil {
		err = errGatewayUnhooked
	}
	off, serr := gw.Suspend()
	switch {
	case serr != nil && off:
		fmt.Fprintln(s.log, "writ-agent: gateway:", err, "; IPv4 forwarding turned off, its record not updated:", serr)
	case serr != nil:
		fmt.Fprintln(s.log, "writ-agent: gateway:", err, "; forwarding not turned off:", serr)
	case off:
		fmt.Fprintln(s.log, "writ-agent: gateway:", err, "; IPv4 forwarding turned off until the anchor is back")
	default:
		fmt.Fprintln(s.log, "writ-agent: gateway:", err)
	}
}

type integrator interface {
	Integrate(served []netip.Addr) error
	Refresh() error
	SetExit(on bool) error
	Close() error
}

func supervise(cfg *config.Config, uid, gid uint32, p params.Params, exe string, args []string, rt *parentRoutes, h *hangup, status *os.File) error {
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
	var gw gatewayKernel
	steps := &gatewaySteps{unread: cfg.Gateway.Unread, ready: func() (bool, error) { return gatewayReady(rt) }, install: func() (gatewayKernel, error) { return installGateway(cfg, name, &p) },
		restore: func() error { return uninstallGateway(cfg) }, stopped: func(restored bool) { gatewayStopped(rt, restored) }, log: os.Stderr}
	if cfg.Gateway.Enabled {
		if gw, err = steps.start(); err != nil {
			td.Close()
			return fmt.Errorf("gateway: %w", err)
		}
		defer steps.stop(gw)
	}
	ops, res := parentOps(cfg, name, p.NetworkName.Bytes())
	if res != nil {
		rt.resolver = res.SetExit
		rt.resolver(rt.want.Exit)
	}
	ops.Pinned, ops.Reload, ops.Tick = rt.pinned, rt.reload, rt.tick
	if gw != nil {
		ops.Tick = func() {
			rt.tick()
			steps.tick(gw)
		}
	}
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
	cmd, err := privsep.Spawn(exe, args, uid, gid, td.File(), child, notifyR, status)
	status.Close()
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
	return childExit(err)
}

func parentOps(cfg *config.Config, ifname string, label []byte) (privsep.Ops, integrator) {
	ops := privsep.Ops{Add: netcfg.Add}
	if !cfg.DNS.Enabled {
		return ops, nil
	}
	port := cfg.DNS.Port
	if lo := dnsLoopback(&cfg.DNS); lo.IsValid() {
		ops.Loopback, port = lo.Addr(), lo.Port()
	}
	ops.Listen = func(a netip.Addr) (*os.File, *os.File, error) { return netcfg.Listen(a, port) }
	res, err := newIntegrator(&cfg.DNS, ifname, label, port)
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

var (
	errLink       = errors.New("is a symbolic link")
	errNotRegular = errors.New("is not a regular file")
)

func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s %w: replace it with a regular file", path, errLink)
	}
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s %w", path, errNotRegular)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func memberPreflight(cfg *config.Config, dir, deleg string, euid int) error {
	if euid != 0 {
		return nil
	}
	if cfg.User == "" {
		return errNoUser
	}
	uid, _, err := lookup(cfg.User)
	if err != nil {
		return err
	}
	return memberOwned(dir, deleg, cfg.User, uid)
}

func memberOwned(dir, deleg, name string, uid uint32) error {
	key := filepath.Join(dir, memberKeys)
	for _, f := range [...]struct {
		what, path, kind, fix string
		shut                  os.FileMode
	}{
		{"member dir", dir, "directory", fmt.Sprintf("chown -R %s %s && chmod -R go-w %s", name, dir, dir), 0o022},
		{"member key", key, "regular file", fmt.Sprintf("chown %s %s && chmod 600 %s", name, key, key), 0o077},
		{"delegation", deleg, "regular file", fmt.Sprintf("chown %s %s && chmod go-w %s", name, deleg, deleg), 0o022},
	} {
		info, err := os.Lstat(f.path)
		if err != nil {
			return fmt.Errorf("%s: %w", f.what, err)
		}
		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			return fmt.Errorf("%s %s is a symbolic link: replace it with a %s owned by %s", f.what, f.path, f.kind, name)
		}
		if mode.IsDir() != (f.kind == "directory") || !mode.IsDir() && !mode.IsRegular() {
			return fmt.Errorf("%s %s is not a %s: replace it with a %s owned by %s", f.what, f.path, f.kind, f.kind, name)
		}
		err = owned(f.path, uid)
		if errors.Is(err, errOwner) || err == nil && mode.Perm()&f.shut != 0 {
			st, _ := info.Sys().(*syscall.Stat_t)
			return fmt.Errorf("%s %s is owned by %s with mode %04o, not owned by %s alone: %s", f.what, f.path, userName(int(st.Uid)), mode.Perm(), name, f.fix)
		}
		if err != nil {
			return fmt.Errorf("%s: %w", f.what, err)
		}
	}
	return nil
}

type runner interface {
	Run(ctx context.Context) error
}

func childMain(cfg *config.Config) error {
	return inChild(cfg, cfg.Keys(), func(ctx context.Context, k *keys.Keys, td tun.Device, parent *privsep.Client, log *slog.Logger) (runner, error) {
		return openServing(cfg, statusListener(), log, func(waiting func(bool, error)) (statusRunner, error) {
			a, err := run.Open(ctx, *cfg, k, td, newBind(&cfg.Tunnel), log, parent, waiting)
			if err != nil {
				return nil, err
			}
			go announced(os.NewFile(routesFD, "routes"), a.RoutesChanged)
			return a, nil
		})
	})
}

type statusRunner interface {
	runner
	statusd.Source
}

type served struct {
	statusRunner
	status *statusd.Server
}

func (s served) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { s.status.Close() })
	defer stop()
	defer s.status.Close()
	return s.statusRunner.Run(ctx)
}

func openServing(cfg *config.Config, l net.Listener, log *slog.Logger, open func(waiting func(bool, error)) (statusRunner, error)) (runner, error) {
	var srv *statusd.Server
	starting := statusd.NewStarting(buildinfo.Revision())
	if l != nil {
		var err error
		if srv, err = run.StatusServer(cfg, l, starting, log); err != nil {
			l.Close()
			log.Warn("status socket", "err", err)
		}
	}
	if srv == nil {
		r, err := open(nil)
		if err != nil {
			return nil, err
		}
		return r, nil
	}
	go serveStatus(srv, log)
	a, err := open(starting.Waiting)
	if err != nil {
		srv.Close()
		return nil, err
	}
	srv.Set(a)
	return served{a, srv}, nil
}

func serveStatus(srv *statusd.Server, log *slog.Logger) {
	if err := srv.Serve(); !errors.Is(err, net.ErrClosed) {
		log.Error("status socket stopped", "err", err)
	}
}

func memberChild(cfg *config.Config, keyPath string, d *delegation.Delegation) error {
	return inChild(cfg, keyPath, func(ctx context.Context, k *keys.Keys, td tun.Device, parent *privsep.Client, log *slog.Logger) (runner, error) {
		os.NewFile(routesFD, "routes").Close()
		os.NewFile(statusFD, "status").Close()
		return run.OpenMember(ctx, *cfg, k, d, td, newBind(&cfg.Tunnel), log, parent)
	})
}

func inChild(cfg *config.Config, keyPath string, open func(context.Context, *keys.Keys, tun.Device, *privsep.Client, *slog.Logger) (runner, error)) error {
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
		return fmt.Errorf("keys, read as %s: %w", userName(os.Getuid()), err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	privsep.Orphaned(time.Second, stop)
	a, err := open(ctx, k, td, parent, slog.New(slog.NewTextHandler(os.Stderr, nil)))
	if stopped(ctx, err) {
		td.Close()
		return nil
	}
	if err != nil {
		td.Close()
		return err
	}
	if err := a.Run(ctx); !stopped(ctx, err) {
		return err
	}
	return nil
}

func stopped(ctx context.Context, err error) bool {
	return errors.Is(err, context.Canceled) && ctx.Err() != nil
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
