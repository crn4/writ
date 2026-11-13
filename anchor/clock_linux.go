//go:build linux

package anchor

import (
	"time"

	"golang.org/x/sys/unix"
)

func clockSynced(maxErr time.Duration) (bool, error) {
	var t unix.Timex
	s, err := unix.Adjtimex(&t)
	if err != nil {
		return false, err
	}
	return s != unix.TIME_ERROR && t.Status&unix.STA_UNSYNC == 0 && time.Duration(t.Maxerror)*time.Microsecond <= maxErr, nil
}
