package main

import "golang.zx2c4.com/wireguard/tun"

func childTUN() (tun.Device, error) {
	td, _, err := tun.CreateUnmonitoredTUNFromFD(tunFD)
	return td, err
}
