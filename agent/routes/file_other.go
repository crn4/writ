//go:build !unix

package routes

import (
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/params"
)

func Read(string, uint32, params.ULA, int) ([]dataplane.Choice, error) { return nil, ErrUnsupported }

func Write(string, uint32, []dataplane.Choice) error { return ErrUnsupported }
