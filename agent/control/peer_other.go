//go:build !linux && !darwin

package control

import (
	"errors"
	"net"
)

func peerUID(*net.UnixConn) (uint32, error) {
	return 0, errors.ErrUnsupported
}
