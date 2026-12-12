package mobile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/conn"

	"github.com/crn4/writ/agent/clock"
)

func TestPhoneSettlesAnInterruptedReplacementOfTheLedger(t *testing.T) {
	b, k := offline(t, 5), newKeys(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SettingsFile), []byte(`{"memory_limit": 0, "procs": 0, "snapshot": false, "loop": {"tick": "50ms", "sweep": "1s", "step": "1s"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	addr := address(t, b, k)
	c, err := start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	c.Stop()
	l := filepath.Join(dir, ledgerDir)
	if err := os.WriteFile(filepath.Join(l, "id"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(l, l+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(l+".new", 0o700); err != nil {
		t.Fatal(err)
	}
	c, err = start(dir, b, k, netTUN(&addr, nil), conn.NewDefaultBind(), clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	logs := strings.Join(c.logs.snapshot(), "\n")
	c.Stop()
	if id, _ := os.ReadFile(filepath.Join(l, "id")); string(id) != "old" || !strings.Contains(logs, "a replacement of the ledger was cut short") {
		t.Fatalf("the ledger is %q:\n%s", id, logs)
	}
	for _, left := range []string{l + ".old", l + ".new"} {
		if _, err := os.Lstat(left); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is left: %v", left, err)
		}
	}
}

func TestResetRemovesTheRecordOfARefusal(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{ledgerDir + ".refused", "." + ledgerDir + ".refused.123"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("5:00\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ledgerDir + ".refused", "." + ledgerDir + ".refused.123"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is left: %v", name, err)
		}
	}
}

func TestResetRemovesTheRecordOfAnAttempt(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{ledgerDir + ".tried", "." + ledgerDir + ".tried.123"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("5:00:1:false\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Reset(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{ledgerDir + ".tried", "." + ledgerDir + ".tried.123"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s is left: %v", name, err)
		}
	}
}
