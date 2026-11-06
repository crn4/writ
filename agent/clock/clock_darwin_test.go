package clock

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/crn4/writ/fresh"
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

func TestReadBoot(t *testing.T) {
	uuid := func() (string, error) { return "0f6b3a5e-8c1d-4e2f-9a7b-1c2d3e4f5a6b", nil }
	denied := func() (string, error) { return "", unix.EPERM }
	when := func() (int64, int64, error) { return 1762440000, 5, nil }
	broken := func() (int64, int64, error) { return 0, 0, unix.EPERM }
	zero := func() (int64, int64, error) { return 0, 0, nil }
	fromUUID, _ := parseBoot("0f6b3a5e-8c1d-4e2f-9a7b-1c2d3e4f5a6b")
	fromTime, _ := bootFromTime(1762440000, 5)
	for _, c := range []struct {
		name string
		u    func() (string, error)
		w    func() (int64, int64, error)
		want fresh.BootID
		ok   bool
	}{
		{"session uuid", uuid, broken, fromUUID, true},
		{"boot time when the uuid is denied", denied, when, fromTime, true},
		{"both denied", denied, broken, fresh.BootID{}, false},
		{"boot time out of range", denied, zero, fresh.BootID{}, false},
		{"malformed uuid", func() (string, error) { return "zz", nil }, when, fresh.BootID{}, false},
	} {
		id, err := readBoot(c.u, c.w)
		if (err == nil) != c.ok || c.ok && id != c.want || !c.ok && c.name != "both denied" && !errors.Is(err, ErrBoot) {
			t.Errorf("%s: %x %v", c.name, id, err)
		}
	}
}

func TestBootIsKeptForTheProcess(t *testing.T) {
	a, err := Boot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		boot.Lock()
		boot.id = a
		boot.Unlock()
	})
	boot.Lock()
	boot.id[0] ^= 1
	want := boot.id
	boot.Unlock()
	if b, err := Boot(); err != nil || b != want {
		t.Fatalf("boot id read again: %x %v", b, err)
	}
}

func TestBootTimeIsStable(t *testing.T) {
	s1, u1, err := bootTime()
	if err != nil {
		t.Fatal(err)
	}
	s2, u2, err := bootTime()
	if err != nil || s1 != s2 || u1 != u2 {
		t.Fatalf("boot time moved: %d.%d %d.%d %v", s1, u1, s2, u2, err)
	}
}
