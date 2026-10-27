//go:build !darwin && !linux

package netwatch

import "context"

func open(context.Context) (<-chan struct{}, <-chan struct{}, error) { return nil, nil, nil }
