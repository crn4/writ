//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"syscall"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/netcfg"
	"github.com/crn4/writ/agent/privsep"
	"github.com/crn4/writ/agent/run"
	"github.com/crn4/writ/params"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
)

const (
	tunFD     = 3
	privsepFD = 4
)

var (
	errNotRoot = errors.New("run starts as root and drops to the configured user")
	errNoUser  = errors.New("config: user is required to run")
	errRoot    = errors.New("the child must not run as root")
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
	return uint32(uid), uint32(gid), nil
}

func serve(cfg *config.Config, path string) error {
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
	return supervise(cfg.Tunnel.Interface, cfg.Tunnel.MTU, uid, gid, g.Params.NetworkPrefix, exe, []string{"child", "-config", path})
}

func supervise(ifname string, mtu int, uid, gid uint32, prefix params.ULA, exe string, args []string) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	td, err := tun.CreateTUN(ifname, mtu)
	if err != nil {
		return err
	}
	name, err := td.Name()
	if err == nil {
		err = netcfg.Up(name)
	}
	if err != nil {
		td.Close()
		return err
	}
	parent, child, err := privsep.Pair()
	if err != nil {
		td.Close()
		return err
	}
	defer parent.Close()
	cmd, err := privsep.Spawn(exe, args, uid, gid, td.File(), child)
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
	go func() {
		if err := privsep.NewParent(name, prefix, netcfg.Add).Serve(parent); !errors.Is(err, net.ErrClosed) {
			fmt.Fprintln(os.Stderr, "writ-agent: address requests:", err)
		}
	}()
	return cmd.Wait()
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

func childMain(cfg *config.Config) error {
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
	parent, err := privsep.NewClient(os.NewFile(privsepFD, "privsep"), 5*time.Second)
	if err != nil {
		td.Close()
		return err
	}
	defer parent.Close()
	k, err := keys.Load(cfg.Keys())
	if err != nil {
		td.Close()
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	privsep.Orphaned(time.Second, stop)
	a, err := run.Open(*cfg, k, td, conn.NewDefaultBind(), slog.New(slog.NewTextHandler(os.Stderr, nil)), parent.Address)
	if err != nil {
		td.Close()
		return err
	}
	if err := a.Run(ctx); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
