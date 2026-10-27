package main

import (
	"os"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/resolver"
)

func newIntegrator(c *config.DNS, ifname string, label []byte) (integrator, error) {
	return resolver.NewResolved(c.Bus, ifname, label, c.Port, os.Geteuid(), time.Duration(c.BusTimeout))
}
