package clock

import (
	"os"

	"golang.org/x/sys/unix"

	"github.com/crn4/writ/fresh"
)

func Seconds() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return uint64(ts.Sec), nil
}

func Boot() (fresh.BootID, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return fresh.BootID{}, err
	}
	return parseBoot(string(b))
}
