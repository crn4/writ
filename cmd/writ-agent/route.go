//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"time"

	"github.com/crn4/writ/agent/clientroute"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/agent/run"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

var (
	errNoRoute    = errors.New("no such route")
	errExclusive  = errors.New("exit and other client routes are exclusive: route none first")
	errNotSettled = errors.New("the running agent did not install the chosen routes; see its log")
)

func route(cfg *config.Config, args []string, replace bool, out io.Writer) error {
	g, err := run.Genesis(cfg.Genesis)
	if err != nil {
		return err
	}
	network := g.Params.NetworkPrefix
	if len(args) == 1 && args[0] == "list" {
		c, err := routes.Read(cfg.Routes.File, 0, network, cfg.Routes.Max)
		if err != nil {
			return err
		}
		if dataplane.IsExit(c) {
			fmt.Fprintf(out, "exit %x\n", c[0].Gateway)
			return nil
		}
		for _, ch := range c {
			fmt.Fprintf(out, "%x %s\n", ch.Gateway, dataplane.NetPrefix(ch.Prefix))
		}
		return nil
	}
	switch {
	case len(args) == 3 && (args[0] == "add" || args[0] == "del"), len(args) == 2 && args[0] == "exit", len(args) == 1 && args[0] == "none":
	default:
		return errUsage
	}
	if os.Geteuid() != 0 {
		return errNotRoot
	}
	var gw op.KeyID
	if len(args) > 1 {
		if gw, err = routes.ParseGateway(args[1]); err != nil {
			return err
		}
	}
	var p op.Prefix
	if len(args) > 2 {
		if p, err = routes.ParsePrefix(args[2]); err != nil {
			return err
		}
	}
	if err := runDirs(cfg); err != nil {
		return err
	}
	dir, err := lockInstance(cfg.Routes.Lock+".route", time.Duration(cfg.Routes.LockWait))
	if err != nil {
		return err
	}
	defer dir.Close()
	cur, err := routes.Read(cfg.Routes.File, 0, network, cfg.Routes.Max)
	if err != nil {
		return err
	}
	ch := dataplane.Choice{Gateway: gw, Prefix: p}
	next := slices.Clone(cur)
	switch args[0] {
	case "add":
		switch {
		case cfg.Gateway.Enabled:
			return errGatewayRoutes
		case !routesSupported():
			return routes.ErrUnsupported
		case dataplane.IsExit(cur):
			return errExclusive
		case slices.Contains(cur, ch):
			return applyRoutes(cfg, cur)
		}
		if replace {
			next = slices.DeleteFunc(next, func(c dataplane.Choice) bool { return c.Prefix == p })
		}
		next = append(next, ch)
	case "del":
		if dataplane.IsExit(cur) {
			return errExclusive
		}
		i := slices.Index(next, ch)
		if i < 0 {
			return errNoRoute
		}
		next = slices.Delete(next, i, i+1)
	case "exit":
		switch {
		case cfg.Gateway.Enabled:
			return errGatewayRoutes
		case len(cur) > 0 && !dataplane.IsExit(cur):
			return errExclusive
		}
		if err := checkExit(cfg, network); err != nil {
			return err
		}
		next = []dataplane.Choice{{Gateway: gw, Prefix: op.Prefix{Size: 4}}, {Gateway: gw, Prefix: op.Prefix{Size: 16}}}
	case "none":
		next = nil
	}
	if err := dataplane.CheckChoice(network, next, cfg.Routes.Max); err != nil {
		return err
	}
	if err := routes.Write(cfg.Routes.File, 0, next); err != nil {
		return err
	}
	return applyRoutes(cfg, next)
}

func routesSupported() bool { return runtime.GOOS == "linux" || runtime.GOOS == "darwin" }

func applyRoutes(cfg *config.Config, c []dataplane.Choice) error {
	lock, idle, err := tryLock(cfg.Routes.Lock, 0)
	if err != nil {
		return err
	}
	if !idle {
		if !routesSupported() {
			return nil
		}
		if err := signalParent(cfg.Routes.Pid); err != nil {
			return err
		}
		return settled(cfg, c)
	}
	defer lock.Close()
	if !routesSupported() {
		return nil
	}
	uid, _, err := lookup(cfg.User)
	if err != nil {
		return err
	}
	g, err := run.Genesis(cfg.Genesis)
	if err != nil {
		return err
	}
	rt := newParentRoutes(cfg, uid, g.Params.NetworkPrefix)
	rt.want.Prefixes, rt.want.Exit, rt.known = prefixes(c), dataplane.IsExit(c), true
	return rt.apply()
}

func settled(cfg *config.Config, c []dataplane.Choice) error {
	uid, _, err := lookup(cfg.User)
	if err != nil {
		return err
	}
	rc := newParentRoutes(cfg, uid, params.ULA{}).cfg
	deadline := time.Now().Add(time.Duration(cfg.Routes.LockWait))
	for {
		ok, err := clientroute.Settled(&rc, prefixes(c), dataplane.IsExit(c))
		if err == nil && ok {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.Join(errNotSettled, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

var errAgentRuns = errors.New("the agent is running: stop the service first")

func uninstall(cfg *config.Config) error {
	if os.Geteuid() != 0 {
		return errNotRoot
	}
	g, err := run.Genesis(cfg.Genesis)
	if err != nil {
		return err
	}
	if err := runDirs(cfg); err != nil {
		return err
	}
	cli, err := lockInstance(cfg.Routes.Lock+".route", time.Duration(cfg.Routes.LockWait))
	if err != nil {
		return err
	}
	defer cli.Close()
	lock, idle, err := tryLock(cfg.Routes.Lock, 0)
	if err != nil {
		return err
	}
	if !idle {
		return errAgentRuns
	}
	defer lock.Close()
	if err := uninstallGateway(cfg); err != nil {
		return fmt.Errorf("gateway: forwarding not restored, the anchor is kept: %w", err)
	}
	uid, _, err := lookup(cfg.User)
	if err != nil {
		return err
	}
	if err := routes.Write(cfg.Routes.File, 0, nil); err != nil {
		return err
	}
	rt := newParentRoutes(cfg, uid, g.Params.NetworkPrefix)
	return clientroute.Remove(&rt.cfg)
}
