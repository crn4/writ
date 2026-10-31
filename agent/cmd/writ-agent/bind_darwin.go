package main

import (
	"github.com/crn4/writ/agent/bound"
	"github.com/crn4/writ/agent/config"
	"golang.zx2c4.com/wireguard/conn"
)

func newBind(cfg *config.Tunnel) conn.Bind {
	return bound.NewBind(&bound.Interfaces{}, cfg.Buffer, cfg.Endpoints)
}
