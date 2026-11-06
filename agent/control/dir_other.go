//go:build !unix

package control

import "errors"

func CheckDir(string) error { return errors.ErrUnsupported }
