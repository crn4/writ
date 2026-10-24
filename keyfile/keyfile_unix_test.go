//go:build !windows

package keyfile

import (
	"errors"
	"os"
	"testing"
)

func privateChecks(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); !errors.Is(err, ErrPermissions) {
		t.Fatalf("group-readable: got %v", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	link := path + ".link"
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(link); err != ErrFormat {
		t.Fatalf("symlink: got %v", err)
	}
}
