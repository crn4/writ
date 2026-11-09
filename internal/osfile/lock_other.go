//go:build !windows && !(unix && !solaris && !aix)

package osfile

import "errors"

func Lock(string) (func(), error) {
	return nil, errors.New("locking a file is not supported on this system")
}
