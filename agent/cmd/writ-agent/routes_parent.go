//go:build linux || darwin

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/crn4/writ/agent/clientroute"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/params"
	"golang.org/x/sys/unix"
)

var errGatewayRoutes = errors.New("client routes and gateway.enabled on one node are refused")

type parentRoutes struct {
	cfg     clientroute.Config
	file    string
	max     int
	network params.ULA
	gateway bool
	known   bool
	want    clientroute.Want
	notify  int
}

func newParentRoutes(cfg *config.Config, uid uint32, network params.ULA) *parentRoutes {
	return &parentRoutes{cfg: clientroute.Config{Table: cfg.Routes.Table, Priority: cfg.Routes.Priority, UID: uid, State: cfg.Routes.State, Root: "/proc/sys",
		Timeout: time.Duration(cfg.Privsep.Timeout)}, file: cfg.Routes.File, max: cfg.Routes.Max, network: network, gateway: cfg.Gateway.Enabled, notify: -1}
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
	r.want.Prefixes, r.known = prefixes(c), true
	return nil
}

func (r *parentRoutes) apply() error {
	if !r.known {
		return nil
	}
	return clientroute.Apply(&r.cfg, &r.want)
}

func (r *parentRoutes) start() error {
	if err := r.load(); errors.Is(err, errGatewayRoutes) {
		return err
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes kept as installed:", err)
		return nil
	}
	return r.apply()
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
	if err := r.apply(); err != nil {
		fmt.Fprintln(os.Stderr, "writ-agent: routes:", err)
	}
	if r.notify >= 0 {
		if _, err := unix.Write(r.notify, []byte{1}); err != nil && !errors.Is(err, unix.EAGAIN) {
			fmt.Fprintln(os.Stderr, "writ-agent: routes not announced to the child:", err)
		}
	}
}
