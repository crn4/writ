package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sample = `{
	"dir": "/var/lib/writ-agent",
	"genesis": "/etc/writ/genesis.json",
	"anchors": [{"rpc": "tcp://10.0.0.1:26657", "fresh": "http://10.0.0.1:26670"}, {"rpc": "tcp://10.0.0.2:26657", "fresh": "http://10.0.0.2:26670"}],
	"light": {"trust_height": 7, "trust_hash": "` + "0101010101010101010101010101010101010101010101010101010101010101" + `"},
	"freshness": {"ttl": "2m"},
	"tunnel": {"endpoints": {"` + "0202020202020202020202020202020202020202020202020202020202020202" + `": "192.0.2.1:51820"}},
	"control": {"socket": "/run/writ-agent.sock", "allow": [1000]}
}`

func write(t *testing.T, s string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	c, err := Load(write(t, sample))
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(c.Freshness.TTL) != 2*time.Minute || time.Duration(c.Loop.Tick) != time.Second || c.Light.TrustHeight != 7 ||
		len(c.TrustHash()) != 32 || len(c.Endpoints()) != 1 || c.Control.Allow[0] != 1000 || c.Tunnel.ListenPort != 51820 {
		t.Fatalf("%+v", c)
	}
}

func TestLoadRefuses(t *testing.T) {
	for _, c := range []struct{ name, from, to string }{
		{"unknown field", `"dir"`, `"dri"`},
		{"relative dir", `"/var/lib/writ-agent"`, `"writ-agent"`},
		{"one anchor", `, {"rpc": "tcp://10.0.0.2:26657", "fresh": "http://10.0.0.2:26670"}`, ``},
		{"short trust hash", `"trust_hash": "01`, `"trust_hash": "`},
		{"no trust height", `"trust_height": 7`, `"trust_height": 0`},
		{"bad duration", `"ttl": "2m"`, `"ttl": "soon"`},
		{"fractional TTL", `"ttl": "2m"`, `"ttl": "2500ms"`},
		{"endpoint without a port", `"192.0.2.1:51820"`, `"192.0.2.1"`},
		{"endpoint key", `"02020202`, `"0202`},
		{"relative socket", `"/run/writ-agent.sock"`, `"writ-agent.sock"`},
		{"no clients", `"allow": [1000]`, `"allow": [1000], "max_clients": 0`},
		{"small MTU", `"tunnel": {`, `"tunnel": {"mtu": 1200, `},
		{"trailing data", "\n}", "\n} {}"},
	} {
		if !strings.Contains(sample, c.from) {
			t.Fatalf("%s: %q not in the sample", c.name, c.from)
		}
		if _, err := Load(write(t, strings.Replace(sample, c.from, c.to, 1))); err == nil {
			t.Fatalf("%s accepted", c.name)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file: %v", err)
	}
}
