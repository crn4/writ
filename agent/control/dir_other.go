//go:build !unix

package control

import "errors"

func checkDir(string) error { return errors.ErrUnsupported }
