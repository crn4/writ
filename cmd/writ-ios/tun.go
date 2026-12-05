package main

import (
	"errors"
	"os"

	"github.com/crn4/writ/agent/mobile/bridge"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

var errNoTUN = errors.New("writ: no utun descriptor found")

func startFD(dir string, bundle, keys []byte, fd int) error {
	return bridge.Start(dir, bundle, keys, func(int) (tun.Device, error) { return openFD(fd) })
}

func openFD(fd int) (tun.Device, error) {
	if fd < 0 {
		var ok bool
		if fd, ok = findUTUN(); !ok {
			return nil, errNoTUN
		}
	}
	own, err := unix.Dup(fd)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(own, true); err != nil {
		unix.Close(own)
		return nil, err
	}
	return tun.CreateTUNFromFile(os.NewFile(uintptr(own), "/dev/tun"), 0)
}
