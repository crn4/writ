//go:build android

package main

import (
	"errors"

	"github.com/crn4/writ/agent/mobile/bridge"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

var errNoTUN = errors.New("writ: no tunnel descriptor")

func closeFD(fd int) {
	if fd >= 0 {
		unix.Close(fd)
	}
}

func startFD(dir string, bundle, keys []byte, fd int) error {
	if fd < 0 {
		return bridge.Coded(errNoTUN)
	}
	owned := true
	err := bridge.Start(dir, bundle, keys, func(int) (tun.Device, error) {
		if !owned {
			return nil, errNoTUN
		}
		owned = false
		return openFD(fd)
	})
	if owned {
		closeFD(fd)
	}
	return err
}

func openFD(fd int) (tun.Device, error) {
	defer closeFD(fd)
	own, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(own, true); err != nil {
		unix.Close(own)
		return nil, err
	}
	d, _, err := tun.CreateUnmonitoredTUNFromFD(own)
	return d, err
}
