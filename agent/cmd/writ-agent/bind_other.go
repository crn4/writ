//go:build !darwin

package main

import "golang.zx2c4.com/wireguard/conn"

func newBind(int) conn.Bind { return conn.NewDefaultBind() }
