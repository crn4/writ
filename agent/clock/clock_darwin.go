package clock

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"sync"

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

var boot struct {
	sync.Mutex
	id fresh.BootID
}

func Boot() (fresh.BootID, error) {
	boot.Lock()
	defer boot.Unlock()
	if boot.id != (fresh.BootID{}) {
		return boot.id, nil
	}
	id, err := readBoot(sessionUUID, bootTime)
	if err == nil {
		boot.id = id
	}
	return id, err
}

func sessionUUID() (string, error) { return unix.Sysctl("kern.bootsessionuuid") }

func bootTime() (int64, int64, error) {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		return 0, 0, err
	}
	return tv.Sec, int64(tv.Usec), nil
}

func readBoot(uuid func() (string, error), when func() (int64, int64, error)) (fresh.BootID, error) {
	s, err := uuid()
	if err == nil {
		id, err := parseBoot(s)
		if err != nil {
			return id, fmt.Errorf("clock: boot id from kern.bootsessionuuid: %w", err)
		}
		return id, nil
	}
	sec, usec, err2 := when()
	if err2 != nil {
		return fresh.BootID{}, fmt.Errorf("clock: boot id: kern.bootsessionuuid: %v; kern.boottime: %w", err, err2)
	}
	id, err2 := bootFromTime(sec, usec)
	if err2 != nil {
		return id, fmt.Errorf("clock: boot id from kern.boottime %d.%06d: %w", sec, usec, err2)
	}
	return id, nil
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
