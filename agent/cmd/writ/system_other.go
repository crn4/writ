//go:build !darwin

package main

import "github.com/crn4/writ/cli"

func newSystem() cli.System { return nil }
