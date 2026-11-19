//go:build unix && !solaris && !aix

package tmpbin

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSweep(t *testing.T) {
	tmp := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	type kind int
	const (
		noLock kind = iota
		freeLock
		heldLock
		plainFile
		symlink
		lockSymlink
	)
	var holders []*os.File
	defer func() {
		for _, f := range holders {
			f.Close()
		}
	}()
	for _, c := range []struct {
		name string
		kind kind
		age  time.Duration
		kept bool
	}{
		{Prefix + "1", noLock, unlocked + time.Minute, false},
		{Prefix + "2", noLock, unlocked - time.Minute, true},
		{Prefix + "3", freeLock, time.Second, false},
		{Prefix + "4", heldLock, 48 * time.Hour, true},
		{Prefix + "5", plainFile, 48 * time.Hour, true},
		{Prefix + "6", symlink, 48 * time.Hour, true},
		{Prefix + "9", lockSymlink, 48 * time.Hour, true},
		{Prefix + "x7", noLock, 48 * time.Hour, true},
		{Prefix, noLock, 48 * time.Hour, true},
		{"other8", noLock, 48 * time.Hour, true},
	} {
		p := filepath.Join(tmp, c.name)
		switch c.kind {
		case plainFile:
			if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		case symlink:
			if err := os.Symlink(outside, p); err != nil {
				t.Fatal(err)
			}
		default:
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(p, "out")); err != nil {
				t.Fatal(err)
			}
			if c.kind == lockSymlink {
				if err := os.Symlink(filepath.Join(outside, "keep"), filepath.Join(p, lockName)); err != nil {
					t.Fatal(err)
				}
			} else if c.kind != noLock {
				f, err := os.OpenFile(filepath.Join(p, lockName), os.O_CREATE|os.O_RDWR, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				if c.kind == heldLock {
					if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
						t.Fatal(err)
					}
					holders = append(holders, f)
				} else {
					f.Close()
				}
			}
		}
		at := now.Add(-c.age)
		if err := os.Chtimes(p, at, at); err != nil && c.kind != symlink {
			t.Fatal(err)
		}
		defer func(name string, kept bool) {
			_, err := os.Lstat(filepath.Join(tmp, name))
			if got := err == nil; got != kept {
				t.Errorf("%s: kept %v, want %v", name, got, kept)
			}
		}(c.name, c.kept)
	}
	Sweep(tmp, now)
	if _, err := os.Stat(filepath.Join(outside, "keep")); err != nil {
		t.Errorf("sweep followed a symlink: %v", err)
	}
}

func TestDirHeldUntilExit(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	dir, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(dir) != filepath.Clean(tmp) {
		t.Fatalf("dir %s not in %s", dir, tmp)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(dir, old, old); err != nil {
		t.Fatal(err)
	}
	Sweep(tmp, time.Now())
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("live dir swept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, lockName+".new")); err == nil {
		t.Fatal("lock not renamed into place")
	}
	heldMu.Lock()
	f := held[len(held)-1]
	held = held[:len(held)-1]
	heldMu.Unlock()
	f.Close()
	Sweep(tmp, time.Now())
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("dir of a released lock not swept")
	}
}
