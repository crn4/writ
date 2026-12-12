package ledger

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceThatCannotPutTheOldLedgerBack(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "ledger")
	for _, d := range []string{dir, dir + ".new"} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "id"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	down := errors.New("the disk is gone")
	calls := 0
	rename = func(from, to string) error {
		calls++
		if calls == 1 {
			return os.Rename(from, to)
		}
		return down
	}
	t.Cleanup(func() { rename = os.Rename })
	err := Replace(dir+".new", dir)
	if !errors.Is(err, ErrSwap) || !errors.Is(err, down) || calls != 3 {
		t.Fatalf("a replacement that cannot put the old ledger back: %v after %d renames", err, calls)
	}
	if id, err := os.ReadFile(filepath.Join(dir+".old", "id")); err != nil || string(id) != "old" {
		t.Fatalf("the old ledger aside: %q %v", id, err)
	}
	rename = os.Rename
	if restored, err := Restore(dir); !restored || err != nil {
		t.Fatalf("restore: %v %v", restored, err)
	}
	if id, err := os.ReadFile(filepath.Join(dir, "id")); err != nil || string(id) != "old" {
		t.Fatalf("the restored ledger: %q %v", id, err)
	}
}
