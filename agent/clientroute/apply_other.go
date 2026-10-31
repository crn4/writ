//go:build !linux && !darwin

package clientroute

import (
	"errors"
	"net/netip"
)

var ErrUnsupported = errors.New("clientroute: client routes need Linux")

func Settled(c *Config, prefixes []netip.Prefix, exit bool) (bool, error) {
	return len(prefixes) == 0 && !exit, nil
}

func Apply(c *Config, w *Want) error {
	if len(w.Prefixes) == 0 {
		return nil
	}
	return ErrUnsupported
}

func EnsureGuard(c *Config, pinned *Want) error { return nil }

func Unrouted(w *Want) (bool, error) { return true, nil }

func Refresh(w *Want) error { return nil }

func Remove(c *Config) error { return nil }

func Verify(c *Config, w *Want) error { return nil }
