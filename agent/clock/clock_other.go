//go:build !linux && !darwin

package clock

import "github.com/crn4/writ/fresh"

func Seconds() (uint64, error) { return 0, ErrUnsupported }

func Boot() (fresh.BootID, error) { return fresh.BootID{}, ErrUnsupported }
