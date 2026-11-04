//go:build !linux && !darwin

package main

import (
	"errors"
	"io"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/delegation"
)

func serve(*config.Config, string, []string) error { return errors.ErrUnsupported }

func childMain(*config.Config) error { return errors.ErrUnsupported }

func memberChild(*config.Config, string, *delegation.Delegation) error { return errors.ErrUnsupported }

func route(*config.Config, []string, bool, io.Writer) error { return errors.ErrUnsupported }

func uninstall(*config.Config) error { return errors.ErrUnsupported }
