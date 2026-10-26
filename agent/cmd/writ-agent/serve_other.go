//go:build !linux && !darwin

package main

import (
	"errors"

	"github.com/crn4/writ/agent/config"
)

func serve(*config.Config, string) error { return errors.ErrUnsupported }

func childMain(*config.Config) error { return errors.ErrUnsupported }
