//go:build !linux && !darwin

package forwarding

import (
	"errors"
	"time"
)

func Install(*Config, string, time.Duration) (*Installed, error) { return nil, errors.ErrUnsupported }
