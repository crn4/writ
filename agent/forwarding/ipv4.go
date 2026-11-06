//go:build unix

package forwarding

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

var errValue = errors.New("forwarding: net.inet.ip.forwarding is neither 0 nor 1")

type record struct {
	Boot   string `json:"boot"`
	Before string `json:"before"`
	Wrote  string `json:"wrote"`
}

type knob struct {
	read  func() (string, error)
	write func(string) error
	boot  func() (string, error)
}

type IPv4 struct {
	k     knob
	state string
	rec   record
}

func value(v string) error {
	if v != "0" && v != "1" {
		return fmt.Errorf("%w: %q", errValue, v)
	}
	return nil
}

func (k knob) get() (string, error) {
	v, err := k.read()
	if err != nil {
		return "", err
	}
	return v, value(v)
}

func loadRecord(state, boot string) (record, bool, error) {
	fd, err := unix.Open(state, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return record{}, false, nil
	}
	if err != nil {
		return record{}, false, err
	}
	f := os.NewFile(uintptr(fd), state)
	defer f.Close()
	var r record
	if err := json.NewDecoder(f).Decode(&r); err != nil {
		return record{}, false, err
	}
	if r.Boot != boot || r.Boot == "" || value(r.Before) != nil || value(r.Wrote) != nil {
		return record{}, false, nil
	}
	return r, true, nil
}

func saveRecord(state string, r record) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := state + ".tmp"
	fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, state)
	}
	return err
}

func installIPv4(k knob, state string) (*IPv4, error) {
	boot, err := k.boot()
	if err != nil {
		return nil, err
	}
	rec, ok, err := loadRecord(state, boot)
	if err != nil {
		return nil, err
	}
	now, err := k.get()
	if err != nil {
		return nil, err
	}
	if !ok || rec.Before == rec.Wrote {
		rec = record{Boot: boot, Before: now}
	}
	rec.Wrote = "1"
	if err := saveRecord(state, rec); err != nil {
		return nil, err
	}
	f := &IPv4{k: k, state: state, rec: rec}
	if now != rec.Wrote {
		if err := k.write(rec.Wrote); err != nil {
			return nil, errors.Join(err, f.Remove())
		}
	}
	return f, nil
}

func (f *IPv4) mark(wrote string) error {
	if f.rec.Wrote == wrote {
		return nil
	}
	rec := f.rec
	rec.Wrote = wrote
	if err := saveRecord(f.state, rec); err != nil {
		return err
	}
	f.rec = rec
	return nil
}

func (f *IPv4) Recheck() (string, error) {
	if err := f.mark("1"); err != nil {
		return "", err
	}
	now, err := f.k.read()
	if err != nil || now == "1" {
		return "", err
	}
	return now, f.k.write("1")
}

func (f *IPv4) Suspend() (bool, error) {
	now, err := f.k.get()
	if err != nil || now == "0" {
		return false, err
	}
	if err := f.k.write("0"); err != nil {
		return false, err
	}
	return true, f.mark("0")
}

func (f *IPv4) Remove() error {
	return restoreIPv4(f.k, f.state, f.rec)
}

func restoreIPv4(k knob, state string, rec record) error {
	now, err := k.get()
	if err != nil {
		return err
	}
	if now == rec.Wrote && rec.Before != rec.Wrote {
		if err := k.write(rec.Before); err != nil {
			return err
		}
	}
	if err := os.Remove(state); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func uninstallIPv4(k knob, state string) error {
	boot, err := k.boot()
	if err != nil {
		return err
	}
	rec, ok, err := loadRecord(state, boot)
	if err != nil {
		return err
	}
	if !ok {
		if err := os.Remove(state); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return restoreIPv4(k, state, rec)
}
