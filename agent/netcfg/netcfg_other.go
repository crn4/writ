//go:build !linux && !darwin

package netcfg

import (
	"errors"
	"net/netip"
)

func Up(string) error { return errors.ErrUnsupported }

func Add(string, netip.Prefix) error { return errors.ErrUnsupported }
