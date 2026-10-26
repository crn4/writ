package clock

import (
	"golang.org/x/sys/unix"

	"github.com/crn4/writ/fresh"
)

func Seconds() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec), nil
}

func Boot() (fresh.BootID, error) {
	s, err := unix.Sysctl("kern.bootsessionuuid")
	if err != nil {
		return fresh.BootID{}, err
	}
	return parseBoot(s)
}
