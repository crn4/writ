package main

import (
	"net/netip"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/resolver"
)

func dnsLoopback(c *config.DNS) netip.AddrPort {
	a, _ := c.LoopbackAddr()
	return a
}

func newIntegrator(c *config.DNS, _ string, label []byte, port uint16) (integrator, error) {
	f, err := resolver.NewFiles(c.Resolvers, label, port)
	if err == nil {
		err = f.Close()
	}
	if err != nil {
		return nil, err
	}
	return f, nil
}
