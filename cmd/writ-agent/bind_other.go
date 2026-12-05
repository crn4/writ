//go:build !darwin

package main

import (
	"github.com/crn4/writ/agent/config"
	"golang.zx2c4.com/wireguard/conn"
)

func newBind(*config.Tunnel) conn.Bind { return conn.NewDefaultBind() }
