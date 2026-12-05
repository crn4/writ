package main

import (
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/forwarding"
	"github.com/crn4/writ/params"
)

type nftGateway struct{ *forwarding.Installed }

func (nftGateway) Recheck() (string, error) { return "", nil }

func (nftGateway) Suspend() (bool, error) { return false, nil }

func gatewayReady(*parentRoutes) (bool, error) { return true, nil }

func gatewayStopped(*parentRoutes, bool) {}

func installGateway(cfg *config.Config, name string, p *params.Params) (gatewayKernel, error) {
	fw, err := forwarding.Install(&forwarding.Config{Interface: name, Network: p.NetworkPrefix, MTU: cfg.Tunnel.MTU, SNAT: cfg.Gateway.SNAT, Mark: cfg.Gateway.Mark},
		cfg.Gateway.State, time.Duration(cfg.Gateway.Timeout))
	if err != nil {
		return nil, err
	}
	return nftGateway{fw}, nil
}

func uninstallGateway(*config.Config) error { return nil }
