package main

import (
	"net/netip"
	"os"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/resolver"
)

func dnsLoopback(*config.DNS) netip.AddrPort { return netip.AddrPort{} }

func newIntegrator(c *config.DNS, ifname string, label []byte, port uint16) (integrator, error) {
	return resolver.NewResolved(c.Bus, ifname, label, port, os.Geteuid(), time.Duration(c.BusTimeout))
}
