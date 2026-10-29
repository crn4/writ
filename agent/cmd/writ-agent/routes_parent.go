//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"time"

	"github.com/crn4/writ/agent/clientroute"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/params"
	"golang.org/x/sys/unix"
)

var (
	errGatewayRoutes = errors.New("client routes and gateway.enabled on one node are refused")
	errExitResolvers = errors.New("exit needs exit.resolvers outside the network and dns.enabled")
	errExitSystem    = errors.New("exit is not supported on this system yet")
	errExitMac       = errors.New("exit on macOS needs the NetworkExtension build: pf does not see every flow, so it cannot be a kill switch")
)

func checkExit(cfg *config.Config, network params.ULA) error {
	switch runtime.GOOS {
	case "linux":
	case "darwin":
		return errExitMac
	default:
		return errExitSystem
	}
	rs, err := cfg.ExitResolvers()
	if err != nil || len(rs) == 0 || !cfg.DNS.Enabled {
		return errExitResolvers
	}
	for _, a := range rs {
		if b := a.As16(); a.Is6() && [6]byte(b[:6]) == [6]byte(network) {
			return errExitResolvers
		}
	}
	return nil
}

type parentRoutes struct {
	conf     *config.Config
	cfg      clientroute.Config
	file     string
	max      int
	network  params.ULA
	gateway  bool
	known    bool
	want     clientroute.Want
	notify   int
	epoch    byte
	resolver func(on bool) error
}

func newParentRoutes(cfg *config.Config, uid uint32, network params.ULA) *parentRoutes {
	return &parentRoutes{conf: cfg, cfg: clientroute.Config{Table: cfg.Routes.Table, Priority: cfg.Routes.Priority, UID: uid, State: cfg.Routes.State, Root: "/proc/sys",
		Sys: "/sys", Timeout: time.Duration(cfg.Privsep.Timeout), Interface: cfg.Tunnel.Interface, Network: network, DNSPort: cfg.DNS.Port,
		BridgeMark: cfg.Gateway.Mark, Resolvers: resolvers(cfg)}, file: cfg.Routes.File, max: cfg.Routes.Max, network: network, gateway: cfg.Gateway.Enabled, notify: -1}
}

func only(err, target error) bool {
	if err == target {
		return true
	}
	j, ok := err.(interface{ Unwrap() []error })
	if !ok || len(j.Unwrap()) == 0 {
		return false
	}
	for _, e := range j.Unwrap() {
		if !only(e, target) {
			return false
		}
	}
	return true
}

func resolvers(cfg *config.Config) []netip.Addr {
	rs, _ := cfg.ExitResolvers()
	return rs
}

func (r *parentRoutes) accepts(on bool, epoch byte) bool {
	return r.want.Bound != on && (!on || epoch == r.epoch)
}

var errStillRouted = errors.New("the chosen routes are still installed")

func (r *parentRoutes) bound(on bool, epoch byte) error {
	if r.accepts(on, epoch) {
		r.want.Bound = on
		if err := r.apply(); err != nil {
			fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
		}
	} else if on && r.want.Bound && epoch == r.epoch {
		if err := clientroute.Refresh(&r.want); err != nil {
			fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
		}
	}
	if on {
		return nil
	}
	gone, err := clientroute.Unrouted(&r.want)
	if err != nil || !gone {
		return errors.Join(errStillRouted, err)
	}
	return nil
}

func (r *parentRoutes) child() {
	r.epoch++
	r.want.Bound = false
	if err := r.apply(); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	}
	r.announce()
}

func (r *parentRoutes) announce() {
	if r.notify < 0 {
		return
	}
	if _, err := unix.Write(r.notify, []byte{r.epoch}); err != nil && !errors.Is(err, unix.EAGAIN) {
		fmt.Fprintln(os.Stderr, "writ-agent: routes not announced to the child:", err)
	}
}

func prefixes(c []dataplane.Choice) []netip.Prefix {
	out := make([]netip.Prefix, len(c))
	for i := range c {
		out[i] = dataplane.NetPrefix(c[i].Prefix)
	}
	return out
}

func (r *parentRoutes) load() error {
	c, err := routes.Read(r.file, 0, r.network, r.max)
	if err != nil {
		return err
	}
	if r.gateway && len(c) > 0 {
		return errGatewayRoutes
	}
	exit := dataplane.IsExit(c)
	if exit {
		if err := checkExit(r.conf, r.network); err != nil {
			return err
		}
	}
	r.want.Prefixes, r.want.Exit, r.known = prefixes(c), exit, true
	if len(c) == 0 {
		r.want.Bound = false
	}
	return nil
}

func (r *parentRoutes) apply() error {
	if !r.known {
		return clientroute.EnsureGuard(&r.cfg, &r.want)
	}
	if err := clientroute.Apply(&r.cfg, &r.want); err != nil {
		return err
	}
	if r.resolver != nil {
		return r.resolver(r.want.Exit)
	}
	return nil
}

func (r *parentRoutes) tick() {
	if err := r.apply(); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	}
}

func (r *parentRoutes) start() error {
	if err := r.load(); errors.Is(err, errGatewayRoutes) {
		return err
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes kept as installed:", err)
	}
	if err := r.apply(); only(err, clientroute.ErrNotHooked) {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	} else if err != nil {
		return err
	}
	return nil
}

func (r *parentRoutes) link(ifname string) error {
	ifc, err := net.InterfaceByName(ifname)
	if err != nil {
		return err
	}
	r.want.Link = uint32(ifc.Index)
	return r.apply()
}

func (r *parentRoutes) pinned(a netip.Addr) {
	if a.Is4() {
		r.want.V4 = a
	} else {
		r.want.V6 = a
	}
	if err := r.apply(); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	}
}

func (r *parentRoutes) reload() {
	if err := r.load(); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes kept as installed:", err)
		return
	}
	r.epoch++
	if err := r.apply(); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	}
	r.announce()
}
