//go:build !windows

package osfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "k")
	f, err := CreatePrivate(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	info, _ := os.Stat(path)
	if err := CheckPrivate(path, info); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("a fresh private file: %v %v", info.Mode(), err)
	}
	if _, err := CreatePrivate(path); !os.IsExist(err) {
		t.Fatalf("second create: %v", err)
	}
	os.Chmod(path, 0o604)
	info, _ = os.Stat(path)
	if err := CheckPrivate(path, info); err != ErrShared {
		t.Fatalf("readable by others: %v", err)
	}
	if err := SyncDir(filepath.Dir(path)); err != nil {
		t.Fatal(err)
	}
}
