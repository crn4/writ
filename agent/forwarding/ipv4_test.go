//go:build unix

package forwarding

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

type fakeSysctl struct {
	value    string
	boot     string
	writes   []string
	failRead bool
	failSet  bool
	state    string
	saved    []bool
}

func (f *fakeSysctl) knob() knob {
	return knob{
		read: func() (string, error) {
			if f.failRead {
				return "", errors.New("read failed")
			}
			return f.value, nil
		},
		write: func(v string) error {
			_, err := os.Stat(f.state)
			f.saved = append(f.saved, err == nil)
			if f.failSet {
				return errors.New("write failed")
			}
			f.writes = append(f.writes, v)
			f.value = v
			return nil
		},
		boot: func() (string, error) { return f.boot, nil },
	}
}

func writeRecord(t *testing.T, path string, r record) {
	t.Helper()
	b, _ := json.Marshal(r)
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestIPv4Forwarding(t *testing.T) {
	for _, c := range []struct {
		name         string
		before       string
		saved        *record
		foreign      string
		installWrite []string
		removeWrite  []string
		after        string
	}{
		{"off before", "0", nil, "", []string{"1"}, []string{"1", "0"}, "0"},
		{"on before", "1", nil, "", nil, nil, "1"},
		{"after a crash in this boot", "1", &record{Boot: "b1", Before: "0", Wrote: "1"}, "", nil, []string{"0"}, "0"},
		{"a record of another boot", "0", &record{Boot: "b0", Before: "1", Wrote: "1"}, "", []string{"1"}, []string{"1", "0"}, "0"},
		{"turned off by another tool and back", "0", nil, "0", []string{"1"}, []string{"1", "1", "0"}, "0"},
		{"a broken record", "0", &record{Boot: "b1", Before: "7", Wrote: "1"}, "", []string{"1"}, []string{"1", "0"}, "0"},
		{"a crashed run that found it on", "0", &record{Boot: "b1", Before: "1", Wrote: "1"}, "", []string{"1"}, []string{"1", "0"}, "0"},
	} {
		dir := t.TempDir()
		state := filepath.Join(dir, "writ-agent.forwarding")
		f := &fakeSysctl{value: c.before, boot: "b1", state: state}
		if c.saved != nil {
			writeRecord(t, state, *c.saved)
		}
		fw, err := installIPv4(f.knob(), state)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if f.value != "1" || !slices.Equal(f.writes, c.installWrite) || !exists(state) || slices.Contains(f.saved, false) {
			t.Fatalf("%s: install wrote %v, now %s, saved before writing %v", c.name, f.writes, f.value, f.saved)
		}
		if c.foreign != "" {
			f.value = c.foreign
			was, err := fw.Recheck()
			if err != nil || was != c.foreign || f.value != "1" {
				t.Fatalf("%s: recheck %q %v, now %s", c.name, was, err, f.value)
			}
		}
		if was, err := fw.Recheck(); err != nil || was != "" {
			t.Fatalf("%s: a recheck of an untouched value %q %v", c.name, was, err)
		}
		if err := fw.Remove(); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if f.value != c.after || !slices.Equal(f.writes, c.removeWrite) || exists(state) {
			t.Fatalf("%s: remove wrote %v, now %s, state kept %v", c.name, f.writes, f.value, exists(state))
		}
	}
}

func TestIPv4ForwardingChangedByOthersIsKept(t *testing.T) {
	state := filepath.Join(t.TempDir(), "s")
	f := &fakeSysctl{value: "0", boot: "b1", state: state}
	fw, err := installIPv4(f.knob(), state)
	if err != nil {
		t.Fatal(err)
	}
	f.value = "0"
	if err := fw.Remove(); err != nil || len(f.writes) != 1 || exists(state) {
		t.Fatalf("restored over another tool's value: %v %v", f.writes, err)
	}
}

func TestIPv4ForwardingSuspend(t *testing.T) {
	for _, c := range []struct {
		name      string
		before    string
		now       string
		suspended bool
		after     string
	}{
		{"off before", "0", "1", true, "0"},
		{"on before", "1", "1", true, "1"},
		{"already off", "0", "0", false, "0"},
		{"turned off by another tool, on before", "1", "0", false, "0"},
	} {
		for _, stop := range []string{"remove", "crash and uninstall", "crash and restart"} {
			state := filepath.Join(t.TempDir(), "s")
			f := &fakeSysctl{value: c.before, boot: "b1", state: state}
			fw, err := installIPv4(f.knob(), state)
			if err != nil {
				t.Fatal(err)
			}
			f.value = c.now
			if s, err := fw.Suspend(); err != nil || s != c.suspended || f.value != "0" || !exists(state) {
				t.Fatalf("%s: suspended %v %v, now %s, state kept %v", c.name, s, err, f.value, exists(state))
			}
			switch stop {
			case "remove":
				err = fw.Remove()
			case "crash and uninstall":
				err = uninstallIPv4(f.knob(), state)
			case "crash and restart":
				if fw, err = installIPv4(f.knob(), state); err == nil && f.value == "1" {
					err = fw.Remove()
				}
			}
			if err != nil || f.value != c.after || exists(state) {
				t.Fatalf("%s, %s: %v, now %s, want %s", c.name, stop, err, f.value, c.after)
			}
		}
	}
}

func TestIPv4ForwardingResumes(t *testing.T) {
	for _, before := range []string{"0", "1"} {
		state := filepath.Join(t.TempDir(), "s")
		f := &fakeSysctl{value: before, boot: "b1", state: state}
		fw, err := installIPv4(f.knob(), state)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Suspend(); err != nil || f.value != "0" {
			t.Fatal(err)
		}
		if was, err := fw.Recheck(); err != nil || was != "0" || f.value != "1" {
			t.Fatalf("before %s: back on %q %v", before, was, err)
		}
		if err := fw.Remove(); err != nil || f.value != before || exists(state) {
			t.Fatalf("before %s: %v, now %s", before, err, f.value)
		}
	}
}

func TestIPv4ForwardingFailedSuspendKeepsRestore(t *testing.T) {
	state := filepath.Join(t.TempDir(), "s")
	f := &fakeSysctl{value: "0", boot: "b1", state: state}
	fw, err := installIPv4(f.knob(), state)
	if err != nil {
		t.Fatal(err)
	}
	f.failSet = true
	if off, err := fw.Suspend(); err == nil || off || f.value != "1" {
		t.Fatalf("a failed suspension: %v %v, now %s", off, err, f.value)
	}
	f.failSet = false
	if err := fw.Remove(); err != nil || f.value != "0" || exists(state) {
		t.Fatalf("a failed suspension lost the restore: %v, now %s", err, f.value)
	}
}

func TestIPv4ForwardingFailedRestoreKeepsRecord(t *testing.T) {
	state := filepath.Join(t.TempDir(), "s")
	f := &fakeSysctl{value: "0", boot: "b1", state: state}
	fw, err := installIPv4(f.knob(), state)
	if err != nil {
		t.Fatal(err)
	}
	f.failSet = true
	if err := fw.Remove(); err == nil || !exists(state) || f.value != "1" {
		t.Fatalf("a failed restore dropped the record: %v", err)
	}
	f.failSet = false
	if err := uninstallIPv4(f.knob(), state); err != nil || f.value != "0" || exists(state) {
		t.Fatalf("uninstall after a failed restore: %v, now %s", err, f.value)
	}
}

func TestIPv4ForwardingRestoreFailedAtStartThenInstall(t *testing.T) {
	state := filepath.Join(t.TempDir(), "s")
	writeRecord(t, state, record{Boot: "b1", Before: "0", Wrote: "1"})
	f := &fakeSysctl{value: "1", boot: "b1", state: state, failSet: true}
	if err := uninstallIPv4(f.knob(), state); err == nil || !exists(state) || f.value != "1" {
		t.Fatalf("a restore that failed at start: %v, state kept %v", err, exists(state))
	}
	f.failSet = false
	fw, err := installIPv4(f.knob(), state)
	if err != nil || fw.rec.Before != "0" || len(f.writes) != 0 {
		t.Fatalf("install after a failed restore recorded %+v, wrote %v, %v", fw, f.writes, err)
	}
	if err := fw.Remove(); err != nil || f.value != "0" || exists(state) {
		t.Fatalf("remove after a failed restore at start: %v, now %s", err, f.value)
	}
}

func TestIPv4ForwardingFailures(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "s")
	f := &fakeSysctl{value: "0", boot: "b1", state: state, failSet: true}
	if _, err := installIPv4(f.knob(), state); err == nil || exists(state) || f.value != "0" {
		t.Fatalf("a failed write: %v, state kept %v", err, exists(state))
	}
	f = &fakeSysctl{value: "0", boot: "b1", state: filepath.Join(dir, "missing", "s")}
	if _, err := installIPv4(f.knob(), f.state); err == nil || len(f.writes) != 0 {
		t.Fatalf("forwarding turned on without a record: %v %v", f.writes, err)
	}
	f = &fakeSysctl{value: "2", boot: "b1", state: state}
	if _, err := installIPv4(f.knob(), state); !errors.Is(err, errValue) || len(f.writes) != 0 || exists(state) {
		t.Fatalf("an unknown value: %v", err)
	}
	f = &fakeSysctl{value: "0", boot: "b1", state: state, failRead: true}
	if _, err := installIPv4(f.knob(), state); err == nil || len(f.writes) != 0 {
		t.Fatalf("an unreadable value: %v", err)
	}
	target := filepath.Join(dir, "target")
	writeRecord(t, target, record{Boot: "b1", Before: "0", Wrote: "1"})
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	f = &fakeSysctl{value: "1", boot: "b1", state: link}
	if _, err := installIPv4(f.knob(), link); err == nil || len(f.writes) != 0 {
		t.Fatalf("a record through a symlink: %v", err)
	}
	if err := uninstallIPv4(f.knob(), link); err == nil || len(f.writes) != 0 {
		t.Fatalf("uninstall followed a symlink: %v", err)
	}
}

func TestIPv4ForwardingUninstall(t *testing.T) {
	for _, c := range []struct {
		name   string
		saved  *record
		now    string
		writes []string
	}{
		{"a crashed run of this boot", &record{Boot: "b1", Before: "0", Wrote: "1"}, "1", []string{"0"}},
		{"on before the agent", &record{Boot: "b1", Before: "1", Wrote: "1"}, "1", nil},
		{"turned off since", &record{Boot: "b1", Before: "0", Wrote: "1"}, "0", nil},
		{"a record of another boot", &record{Boot: "b0", Before: "0", Wrote: "1"}, "1", nil},
		{"no record", nil, "1", nil},
	} {
		state := filepath.Join(t.TempDir(), "s")
		if c.saved != nil {
			writeRecord(t, state, *c.saved)
		}
		f := &fakeSysctl{value: c.now, boot: "b1", state: state}
		if err := uninstallIPv4(f.knob(), state); err != nil || !slices.Equal(f.writes, c.writes) || exists(state) {
			t.Fatalf("%s: wrote %v, state kept %v, %v", c.name, f.writes, exists(state), err)
		}
	}
}
