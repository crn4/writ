//go:build windows || (unix && !solaris && !aix)

package osfile

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	unlock, err := Lock(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(path); !errors.Is(err, ErrBusy) {
		t.Fatalf("a second lock: %v", err)
	}
	unlock()
	again, err := Lock(path)
	if err != nil {
		t.Fatalf("after the release: %v", err)
	}
	again()
	if _, err := Lock(filepath.Join(path, "missing", "lock")); err == nil || errors.Is(err, ErrBusy) {
		t.Fatalf("an unopenable path: %v", err)
	}
}
