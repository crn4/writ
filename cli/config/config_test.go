package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/crn4/writ/fold"
	"github.com/crn4/writ/keyfile"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	c, err := Load(path, dir)
	if err != nil || c != Default(dir) {
		t.Fatalf("missing file: %+v, %v", c, err)
	}
	for _, tc := range []struct {
		body string
		ok   bool
	}{
		{`{"sig_cache_log": 20}`, true},
		{`{"kdf": {"time": 2, "memory_kib": 65536, "threads": 2}}`, true},
		{`{"sig_cache_log": 25}`, false},
		{`{"recent_issue": 0}`, true},
		{`{"recent_issue": 4294967295}`, true},
		{`{"recent_issue": 4294967296}`, false},
		{`{"invite_seconds": 9}`, false},
		{`{"invite_seconds": 10}`, true},
		{`{"invite_seconds": 240}`, true},
		{`{"invite_seconds": 241}`, false},
		{`{"kdf": {"time": 0, "memory_kib": 65536, "threads": 2}}`, false},
		{`{"home": "relative"}`, false},
		{`{"unknown": 1}`, false},
		{`{"sig_cache_log": 20} {}`, false},
		{`{"sig_cache_log": -1}`, false},
		{`{"sig_cache_log": 20}}`, false},
		{`{"sig_cache_log": 20}]`, false},
		{`{"sig_cache_log": 20} }`, false},
		{`{"sig_cache_log": 20}` + "\n", true},
	} {
		if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path, dir); (err == nil) != tc.ok {
			t.Fatalf("%s: got %v", tc.body, err)
		}
	}
	if fold.MaxCacheLog != 24 || keyfile.DefaultKDF().Validate() != nil {
		t.Fatal("bounds changed: update the cases")
	}
}
