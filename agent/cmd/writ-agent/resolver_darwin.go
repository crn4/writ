package main

import (
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/resolver"
)

func newIntegrator(c *config.DNS, _ string, label []byte) (integrator, error) {
	return resolver.NewFiles(c.Resolvers, label, c.Port)
}
