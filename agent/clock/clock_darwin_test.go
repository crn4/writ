package clock

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestBootFromTime(t *testing.T) {
	a, err := bootFromTime(1762440000, 123456)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		sec, usec int64
		ok, same  bool
	}{
		{1762440000, 123456, true, true},
		{1762440000, 123457, true, false},
		{1762440001, 123456, true, false},
		{0, 1, false, false},
		{-1, 1, false, false},
		{1762440000, -1, false, false},
		{1762440000, 1000000, false, false},
	} {
		id, err := bootFromTime(c.sec, c.usec)
		if (err == nil) != c.ok || c.ok && (id == a) != c.same {
			t.Errorf("%d.%06d: %x %v", c.sec, c.usec, id, err)
		}
	}
}

func TestBootTimeIsReadable(t *testing.T) {
	tv, err := unix.SysctlTimeval("kern.boottime")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bootFromTime(tv.Sec, int64(tv.Usec)); err != nil {
		t.Fatal(err)
	}
}
