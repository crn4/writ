package main

import (
	"github.com/crn4/writ/agent/bound"
	"golang.zx2c4.com/wireguard/conn"
)

func newBind(buffer int) conn.Bind { return bound.NewBind(&bound.Interfaces{}, buffer) }
