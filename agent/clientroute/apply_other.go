//go:build !linux

package clientroute

import (
	"errors"
	"net/netip"
)

var ErrUnsupported = errors.New("clientroute: client routes need Linux")

func Settled(c *Config, prefixes []netip.Prefix) (bool, error) { return len(prefixes) == 0, nil }

func Apply(c *Config, w *Want) error {
	if len(w.Prefixes) == 0 {
		return nil
	}
	return ErrUnsupported
}
