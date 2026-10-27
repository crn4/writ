//go:build !linux && !darwin

package netcfg

import (
	"errors"
	"net/netip"
	"os"
)

func Up(string) error { return errors.ErrUnsupported }

func Add(string, netip.Prefix) error { return errors.ErrUnsupported }

func Listen(netip.Addr, uint16) (*os.File, *os.File, error) { return nil, nil, errors.ErrUnsupported }
