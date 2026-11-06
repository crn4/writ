package main

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"github.com/crn4/writ/agent/config"
)

func TestDNSOnLoopback(t *testing.T) {
	for _, c := range []struct {
		loopback string
		file     string
	}{
		{"", "nameserver 127.0.0.1\nport 54\n"},
		{"127.53.0.1:53", "nameserver 127.53.0.1\n"},
		{"[::1]:853", "nameserver ::1\nport 853\n"},
	} {
		cfg := config.Default()
		cfg.DNS.Resolvers = filepath.Join(t.TempDir(), "resolver")
		if c.loopback != "" {
			cfg.DNS.Loopback = c.loopback
		}
		stale := filepath.Join(cfg.DNS.Resolvers, "home.internal")
		if err := os.Mkdir(cfg.DNS.Resolvers, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(stale, []byte("nameserver 127.0.0.1\nport 54\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		ops, res := parentOps(&cfg, "utun9", []byte("home"))
		if _, err := os.Stat(stale); !os.IsNotExist(err) {
			t.Fatalf("%q: a resolver file left by a crashed agent outlived the start: %v", c.loopback, err)
		}
		if res == nil || ops.Listen == nil || ops.Integrate == nil {
			t.Fatalf("%q: DNS not set up", c.loopback)
		}
		want, _ := cfg.DNS.LoopbackAddr()
		if ops.Loopback != want.Addr() {
			t.Fatalf("%q: DNS on %v", c.loopback, ops.Loopback)
		}
		if err := ops.Integrate([]netip.Addr{ops.Loopback}); err != nil {
			t.Fatal(err)
		}
		if b, err := os.ReadFile(filepath.Join(cfg.DNS.Resolvers, "home.internal")); err != nil || string(b) != c.file {
			t.Fatalf("%q: %q %v", c.loopback, b, err)
		}
		if err := res.Close(); err != nil {
			t.Fatal(err)
		}
	}
}
