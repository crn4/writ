//go:build !linux && !darwin

package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/delegation"
)

func serve(*config.Config, string, []string) error {
	return errors.ErrUnsupported
}

func childMain(*config.Config) error { return errors.ErrUnsupported }

func memberPreflight(*config.Config, string, string, int) error { return nil }

func openRegular(path string) (*os.File, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return os.Open(path)
}

func memberChild(*config.Config, string, *delegation.Delegation) error { return errors.ErrUnsupported }

func route(*config.Config, []string, bool, io.Writer) error { return errors.ErrUnsupported }

func uninstall(*config.Config) error { return errors.ErrUnsupported }

func keepOwner(*os.File, os.FileInfo) error { return nil }

func joinCmd([]string, io.Reader, io.Writer) error { return errors.ErrUnsupported }
