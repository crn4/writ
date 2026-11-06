package clock

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/crn4/writ/fresh"
)

func Seconds() (uint64, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0, fmt.Errorf("clock: monotonic clock: %w", err)
	}
	return uint64(ts.Sec), nil
}

func Boot() (fresh.BootID, error) {
	s, err := unix.Sysctl("kern.bootsessionuuid")
	if err == nil {
		return parseBoot(s)
	}
	tv, err2 := unix.SysctlTimeval("kern.boottime")
	if err2 != nil {
		return fresh.BootID{}, fmt.Errorf("clock: boot id: kern.bootsessionuuid: %v; kern.boottime: %w", err, err2)
	}
	return bootFromTime(tv.Sec, int64(tv.Usec))
}

func bootFromTime(sec, usec int64) (fresh.BootID, error) {
	var id fresh.BootID
	if sec <= 0 || usec < 0 || usec >= 1e6 {
		return id, ErrBoot
	}
	var b [len(bootDomain) + 16]byte
	copy(b[:], bootDomain)
	binary.BigEndian.PutUint64(b[len(bootDomain):], uint64(sec))
	binary.BigEndian.PutUint64(b[len(bootDomain)+8:], uint64(usec))
	sum := sha256.Sum256(b[:])
	copy(id[:], sum[:])
	return id, nil
}

const bootDomain = "writ/boottime"
