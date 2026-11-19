//go:build !unix || solaris || aix

package tmpbin

import "os"

func Dir() (string, error) {
	return os.MkdirTemp("", Prefix)
}
