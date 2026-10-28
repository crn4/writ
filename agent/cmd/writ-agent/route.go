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
	"github.com/crn4/writ/params"
)

var (
	errNoRoute    = errors.New("no such route")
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
		for _, ch := range c {
			fmt.Fprintf(out, "%x %s\n", ch.Gateway, dataplane.NetPrefix(ch.Prefix))
		}
		return nil
	}
	if len(args) != 3 || args[0] != "add" && args[0] != "del" {
		return errUsage
	}
	if os.Geteuid() != 0 {
		return errNotRoot
	}
	gw, err := routes.ParseGateway(args[1])
	if err != nil {
		return err
	}
	p, err := routes.ParsePrefix(args[2])
	if err != nil {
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
	if args[0] == "add" {
		switch {
		case cfg.Gateway.Enabled:
			return errGatewayRoutes
		case runtime.GOOS != "linux":
			return routes.ErrUnsupported
		case slices.Contains(cur, ch):
			return applyRoutes(cfg, cur)
		}
		if replace {
			next = slices.DeleteFunc(next, func(c dataplane.Choice) bool { return c.Prefix == p })
		}
		next = append(next, ch)
	} else {
		i := slices.Index(next, ch)
		if i < 0 {
			return errNoRoute
		}
		next = slices.Delete(next, i, i+1)
	}
	if err := dataplane.CheckChoice(network, next, cfg.Routes.Max); err != nil {
		return err
	}
	if err := routes.Write(cfg.Routes.File, 0, next); err != nil {
		return err
	}
	return applyRoutes(cfg, next)
}

func applyRoutes(cfg *config.Config, c []dataplane.Choice) error {
	lock, idle, err := tryLock(cfg.Routes.Lock)
	if err != nil {
		return err
	}
	if !idle {
		if runtime.GOOS != "linux" {
			return nil
		}
		if err := signalParent(cfg.Routes.Pid); err != nil {
			return err
		}
		return settled(cfg, c)
	}
	defer lock.Close()
	if runtime.GOOS != "linux" {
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
	rt.want.Prefixes, rt.known = prefixes(c), true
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
		ok, err := clientroute.Settled(&rc, prefixes(c))
		if err == nil && ok {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.Join(errNotSettled, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
