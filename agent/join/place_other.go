//go:build !linux

package join

import "os"

func placeNew(tmp, path string) error { return os.Link(tmp, path) }
