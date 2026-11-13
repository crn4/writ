//go:build !linux

package anchor

import "time"

func clockSynced(time.Duration) (bool, error) {
	return true, nil
}
