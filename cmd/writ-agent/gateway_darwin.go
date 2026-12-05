package main

import (
	"time"

	"github.com/crn4/writ/agent/clientroute"
	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/forwarding"
	"github.com/crn4/writ/params"
)

func installGateway(cfg *config.Config, _ string, _ *params.Params) (gatewayKernel, error) {
	fw, err := forwarding.InstallIPv4(cfg.Gateway.State, time.Duration(cfg.Gateway.Timeout))
	if err != nil {
		return nil, err
	}
	return fw, nil
}

func gatewayReady(rt *parentRoutes) (bool, error) { return clientroute.GatewayReady(&rt.cfg) }

func gatewayStopped(rt *parentRoutes, restored bool) { rt.unlink(!restored) }

func uninstallGateway(cfg *config.Config) error {
	return forwarding.UninstallIPv4(cfg.Gateway.State, time.Duration(cfg.Gateway.Timeout))
}
