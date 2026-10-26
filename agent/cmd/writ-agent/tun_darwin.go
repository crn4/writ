package main

import (
	"os"

	"golang.zx2c4.com/wireguard/tun"
)

func childTUN() (tun.Device, error) {
	return tun.CreateTUNFromFile(os.NewFile(tunFD, "tun"), 0)
}
