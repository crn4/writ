//go:build !unix || solaris || aix

package proctest

import "io"

type nop struct{}

func (nop) Close() error { return nil }

func lockPort(int) (io.Closer, bool) { return nop{}, true }

func portDirReady() error { return nil }
