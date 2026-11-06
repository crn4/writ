//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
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
	confirms bool
	resolver func(on bool) error
	read     func() ([]dataplane.Choice, error)
	kernel   func(*clientroute.Config, *clientroute.Want) error
	verify   func(*clientroute.Config, *clientroute.Want) error
}

func newParentRoutes(cfg *config.Config, uid uint32, network params.ULA) *parentRoutes {
	r := &parentRoutes{conf: cfg, cfg: clientroute.Config{Table: cfg.Routes.Table, Priority: cfg.Routes.Priority, UID: uid, State: cfg.Routes.State, Root: "/proc/sys",
		Sys: "/sys", Timeout: time.Duration(cfg.Routes.Kernel), Interface: cfg.Tunnel.Interface, Network: network, DNSPort: cfg.DNS.Port,
		BridgeMark: cfg.Gateway.Mark, Resolvers: resolvers(cfg), Gateway: cfg.Gateway.Enabled}, file: cfg.Routes.File, max: cfg.Routes.Max, network: network, gateway: cfg.Gateway.Enabled, notify: -1,
		kernel: clientroute.Apply, verify: clientroute.Verify}
	r.read = func() ([]dataplane.Choice, error) { return routes.Read(r.file, 0, r.network, r.max) }
	return r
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
	c, err := r.read()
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
	if err := r.kernel(&r.cfg, &r.want); err != nil {
		return err
	}
	if r.resolver != nil {
		if err := r.resolver(r.want.Exit); err != nil {
			fmt.Fprintln(os.Stderr, "writ-agent: DNS integration:", err)
		}
	}
	return nil
}

func (r *parentRoutes) tick() {
	if err := r.apply(); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	}
	if r.unconfirmed() {
		r.announce()
	}
}

func (r *parentRoutes) unconfirmed() bool {
	return r.confirms && r.known && len(r.want.Prefixes) > 0 && !r.want.Bound
}

func refused(err error) bool {
	return errors.Is(err, errGatewayRoutes) || errors.Is(err, errExitResolvers) || errors.Is(err, errExitMac) || errors.Is(err, errExitSystem)
}

func applied(err error) bool { return err == nil || only(err, clientroute.ErrNotHooked) }

func (r *parentRoutes) start() error {
	if err := r.load(); refused(err) {
		return err
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes kept as installed:", err)
	}
	if err := r.apply(); !applied(err) {
		return err
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	}
	if r.known {
		return r.verify(&r.cfg, &r.want)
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

func (r *parentRoutes) unlink(gateway bool) {
	r.want.Link = 0
	r.cfg.Gateway = gateway
	if err := r.apply(); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	}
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
	prev, known := r.want, r.known
	prev.Prefixes = slices.Clone(r.want.Prefixes)
	if err := r.load(); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes kept as installed:", err)
		return
	}
	if err := r.apply(); !applied(err) {
		fmt.Fprintln(os.Stderr, "writ-agent: routes kept as installed:", err)
		r.want, r.known = prev, known
		if err := r.apply(); err != nil {
			fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
		}
		return
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	}
	r.epoch++
	r.announce()
}
