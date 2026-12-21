package config

import (
	"cmp"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const sample = `{
	"dir": "/var/lib/writ-agent",
	"genesis": "/etc/writ/genesis.json",
	"anchors": [{"url": "https://10.0.0.1:26660", "reflect": "10.0.0.1:26670"}, {"url": "https://10.0.0.2:26660"}],
	"light": {"trust_height": 7, "trust_hash": "` + "0101010101010101010101010101010101010101010101010101010101010101" + `"},
	"freshness": {"ttl": "2m"},
	"tunnel": {"listen_port": 51820},
	"endpoints": {"advertise": ["192.0.2.1:51820", "[::ffff:192.0.2.2]:51820"]},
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
		len(must(c.Light.Hash())) != 32 || !c.Endpoints.Discover || c.Control.Allow[0] != 1000 || c.Tunnel.ListenPort != 51820 ||
		!c.DNS.Enabled || c.DNS.Port != 53 || time.Duration(c.DNS.TTL) != 5*time.Second || !c.Pool.Receiver || c.Pool.MaxMembers != 64 ||
		time.Duration(c.Pool.CookieRotate) != 2*time.Minute || time.Duration(c.Pool.Idle) != 5*time.Minute || c.Pool.Buckets != 256 ||
		c.Pool.Deny != 16*c.Pool.MaxMembers || c.Pool.QueueShare != 4 || c.Pool.SourceFloor != 1 ||
		time.Duration(c.Light.StrandedPause) != 5*time.Minute || time.Duration(c.Light.StrandedPauseMax) != 4*time.Hour ||
		time.Duration(c.Filter.IdleTCPClosed) != 2*time.Minute || c.Endpoints.ReflexHold != 2 {
		t.Fatalf("%+v", c)
	}
	refl, err := c.Reflectors()
	if err != nil || len(refl) != 1 || refl[0].String() != "10.0.0.1:26670" {
		t.Fatalf("reflectors %v %v", refl, err)
	}
	adv, err := c.Advertised()
	if err != nil || len(adv) != 2 || !adv[1].Addr().Is4() {
		t.Fatalf("advertised %v %v", adv, err)
	}
	for _, lo := range []string{"", "127.53.0.1:53", "[::1]:1023"} {
		d := c.DNS
		if lo != "" {
			d.Loopback = lo
		}
		if a, err := d.LoopbackAddr(); err != nil || a.String() != cmp.Or(lo, "127.0.0.1:54") {
			t.Fatalf("loopback DNS %q: %v %v", lo, a, err)
		}
	}
}

func TestLoadKeepsAShortTCPIdle(t *testing.T) {
	for _, filter := range []string{`"filter": {"idle_tcp": "1m"}`, `"filter": {"idle_tcp": "119s", "idle_tcp_closed": "1h"}`} {
		if _, err := Load(write(t, strings.Replace(sample, `"tunnel": {`, filter+`, "tunnel": {`, 1))); err != nil {
			t.Fatalf("%s: %v", filter, err)
		}
	}
}

func TestLoadReflexiveHoldBounds(t *testing.T) {
	for _, hold := range []int{0, 8} {
		c, err := Load(write(t, strings.Replace(sample, `"endpoints": {`, fmt.Sprintf(`"endpoints": {"reflexive_hold": %d, `, hold), 1)))
		if err != nil || c.Endpoints.ReflexHold != hold {
			t.Fatalf("reflexive_hold %d: %v", hold, err)
		}
	}
}

func TestLoadKeepsTheShortestStrandedPause(t *testing.T) {
	c, err := Load(write(t, strings.Replace(sample, `"light": {"trust_height": 7,`, `"light": {"snapshot_stranded_pause": "10s", "snapshot_stranded_pause_max": "10s", "trust_height": 7,`, 1)))
	if err != nil || c.Light.StrandedPause != MinStrandedPause {
		t.Fatalf("%+v %v", c.Light, err)
	}
}

func TestLoadRefuses(t *testing.T) {
	for _, c := range []struct{ name, from, to string }{
		{"unknown field", `"dir"`, `"dri"`},
		{"relative dir", `"/var/lib/writ-agent"`, `"writ-agent"`},
		{"no anchor", `[{"url": "https://10.0.0.1:26660", "reflect": "10.0.0.1:26670"}, {"url": "https://10.0.0.2:26660"}]`, `[]`},
		{"no anchors field", `"anchors": [{"url": "https://10.0.0.1:26660", "reflect": "10.0.0.1:26670"}, {"url": "https://10.0.0.2:26660"}],`, ``},
		{"a pinned key of an unknown algorithm", `{"url": "https://10.0.0.2:26660"}`, `{"url": "https://10.0.0.2:26660", "key": {"alg": "rsa", "public": "00"}}`},
		{"a pinned key that does not parse", `{"url": "https://10.0.0.2:26660"}`, `{"url": "https://10.0.0.2:26660", "key": {"alg": "ed25519", "public": "00"}}`},
		{"plain HTTP", `"https://10.0.0.2:26660"`, `"http://10.0.0.2:26660"`},
		{"an anchor by name", `"https://10.0.0.2:26660"`, `"https://anchor:26660"`},
		{"an anchor without a port", `"https://10.0.0.2:26660"`, `"https://10.0.0.2"`},
		{"an anchor URL with a path", `"https://10.0.0.2:26660"`, `"https://10.0.0.2:26660/rpc"`},
		{"an anchor URL with a user", `"https://10.0.0.2:26660"`, `"https://u@10.0.0.2:26660"`},
		{"an anchor URL with port 0", `"https://10.0.0.2:26660"`, `"https://10.0.0.2:0"`},
		{"an anchor URL with an unspecified address", `"https://10.0.0.2:26660"`, `"https://0.0.0.0:26660"`},
		{"an anchor URL with an empty query", `"https://10.0.0.2:26660"`, `"https://10.0.0.2:26660?"`},
		{"an anchor URL with an IPv4-mapped address", `"https://10.0.0.2:26660"`, `"https://[::ffff:10.0.0.2]:26660"`},
		{"short trust hash", `"trust_hash": "01`, `"trust_hash": "`},
		{"no trust height", `"trust_height": 7`, `"trust_height": 0`},
		{"bad duration", `"ttl": "2m"`, `"ttl": "soon"`},
		{"fractional TTL", `"ttl": "2m"`, `"ttl": "2500ms"`},
		{"advertised without a port", `"192.0.2.1:51820"`, `"192.0.2.1"`},
		{"advertised port 0", `"192.0.2.1:51820"`, `"192.0.2.1:0"`},
		{"reflector by name", `"reflect": "10.0.0.1:26670"`, `"reflect": "anchor:26670"`},
		{"reflector with a zone", `"reflect": "10.0.0.1:26670"`, `"reflect": "[2001:db8::1%en0]:26670"`},
		{"reflector unspecified", `"reflect": "10.0.0.1:26670"`, `"reflect": "0.0.0.0:26670"`},
		{"reflector port 0", `"reflect": "10.0.0.1:26670"`, `"reflect": "10.0.0.1:0"`},
		{"switch below the handshake retry", `"endpoints": {`, `"endpoints": {"switch": "7s", `},
		{"a negative reflexive hold", `"endpoints": {`, `"endpoints": {"reflexive_hold": -1, `},
		{"a reflexive hold above 8 rounds", `"endpoints": {`, `"endpoints": {"reflexive_hold": 9, `},
		{"session shorter than WireGuard's", `"endpoints": {`, `"endpoints": {"session": "185s", `},
		{"no endpoint interval", `"endpoints": {`, `"endpoints": {"interval": "0s", `},
		{"no gap between endpoint rounds", `"endpoints": {`, `"endpoints": {"round_gap": "0s", `},
		{"a negative gap between endpoint rounds", `"endpoints": {`, `"endpoints": {"round_gap": "-1s", `},
		{"relative socket", `"/run/writ-agent.sock"`, `"writ-agent.sock"`},
		{"no clients", `"allow": [1000]`, `"allow": [1000], "max_clients": 0`},
		{"fractional keepalive", `"tunnel": {`, `"tunnel": {"keepalive": "1500ms", `},
		{"long keepalive", `"tunnel": {`, `"tunnel": {"keepalive": "19h", `},
		{"no handshake retry", `"tunnel": {`, `"tunnel": {"handshake_retry": "0s", `},
		{"a handshake retry as long as WireGuard's", `"tunnel": {`, `"tunnel": {"handshake_retry": "5s", `},
		{"a removed light client field", `"light": {"trust_height": 7,`, `"light": {"witness_wait": "300ms", "trust_height": 7,`},
		{"a head timeout above the request timeout", `"light": {"trust_height": 7,`, `"light": {"head_timeout": "6s", "trust_height": 7,`},
		{"no head timeout", `"light": {"trust_height": 7,`, `"light": {"head_timeout": "0s", "trust_height": 7,`},
		{"a trusting period beyond an anchor's tenure", `"light": {"trust_height": 7,`, `"light": {"trust_period": "721h", "trust_height": 7,`},
		{"no clock drift", `"light": {"trust_height": 7,`, `"light": {"clock_drift": "0s", "trust_height": 7,`},
		{"clock drift below the freshness floor", `"light": {"trust_height": 7,`, `"light": {"clock_drift": "30s", "trust_height": 7,`},
		{"no status limit", `"light": {"trust_height": 7,`, `"light": {"max_status": 0, "trust_height": 7,`},
		{"no snapshot limit", `"light": {"trust_height": 7,`, `"light": {"max_snapshot": 0, "trust_height": 7,`},
		{"a snapshot limit above 1 GiB", `"light": {"trust_height": 7,`, `"light": {"max_snapshot": 1073741825, "trust_height": 7,`},
		{"no snapshot timeout", `"light": {"trust_height": 7,`, `"light": {"snapshot_timeout": "0s", "trust_height": 7,`},
		{"no snapshot pause", `"light": {"trust_height": 7,`, `"light": {"snapshot_pause": "0s", "trust_height": 7,`},
		{"a longest pause below the pause", `"light": {"trust_height": 7,`, `"light": {"snapshot_pause": "10s", "snapshot_pause_max": "5s", "trust_height": 7,`},
		{"a longest pause over an hour", `"light": {"trust_height": 7,`, `"light": {"snapshot_pause_max": "61m", "trust_height": 7,`},
		{"no rounds beside a ledger", `"light": {"trust_height": 7,`, `"light": {"snapshot_beside_rounds": 0, "trust_height": 7,`},
		{"too many rounds beside a ledger", `"light": {"trust_height": 7,`, `"light": {"snapshot_beside_rounds": 9, "trust_height": 7,`},
		{"no pause before a stranded node stops", `"light": {"trust_height": 7,`, `"light": {"snapshot_stranded_pause": "0s", "trust_height": 7,`},
		{"a pause before a stranded node stops under ten seconds", `"light": {"trust_height": 7,`, `"light": {"snapshot_stranded_pause": "9999ms", "trust_height": 7,`},
		{"a pause before a stranded node stops over an hour", `"light": {"trust_height": 7,`, `"light": {"snapshot_stranded_pause": "61m", "trust_height": 7,`},
		{"a ceiling of the pause below the pause", `"light": {"trust_height": 7,`, `"light": {"snapshot_stranded_pause": "10m", "snapshot_stranded_pause_max": "9m", "trust_height": 7,`},
		{"a ceiling of the pause over a day", `"light": {"trust_height": 7,`, `"light": {"snapshot_stranded_pause_max": "25h", "trust_height": 7,`},
		{"slack below the lag", `"ttl": "2m"`, `"ttl": "2m", "slack": "10s", "lag": "20s"`},
		{"a lag above the protocol's", `"ttl": "2m"`, `"ttl": "2m", "slack": "40s", "lag": "21s"`},
		{"slack below the lag and the longest counted answer", `"ttl": "2m"`, `"ttl": "2m", "slack": "25s", "lag": "20s", "timeout": "3500ms"`},
		{"no freshness log interval", `"ttl": "2m"`, `"ttl": "2m", "log_every": "0s"`},
		{"a fractional freshness log interval", `"ttl": "2m"`, `"ttl": "2m", "log_every": "1500ms"`},
		{"per peer above capacity", `"tunnel": {`, `"filter": {"capacity": 64, "per_peer": 65}, "tunnel": {`},
		{"filter capacity not a power of two", `"tunnel": {`, `"filter": {"capacity": 1000, "per_peer": 64}, "tunnel": {`},
		{"small MTU", `"tunnel": {`, `"tunnel": {"mtu": 1200, `},
		{"fragments not a power of two", `"tunnel": {`, `"filter": {"fragments": 1000}, "tunnel": {`},
		{"fragments per peer above the table", `"tunnel": {`, `"filter": {"fragments": 64, "fragments_per_peer": 65}, "tunnel": {`},
		{"no fragment idle time", `"tunnel": {`, `"filter": {"fragment_idle": "0s"}, "tunnel": {`},
		{"no idle time of a closed TCP flow", `"tunnel": {`, `"filter": {"idle_tcp_closed": "0s"}, "tunnel": {`},
		{"a relative gateway state file", `"tunnel": {`, `"gateway": {"state": "fw"}, "tunnel": {`},
		{"a gateway state file that survives a reboot", `"tunnel": {`, `"gateway": {"state": "/var/lib/fw"}, "tunnel": {`},
		{"a gateway state file outside /run by dots", `"tunnel": {`, `"gateway": {"state": "/run/../var/fw"}, "tunnel": {`},
		{"a huge MTU", `"tunnel": {`, `"tunnel": {"mtu": 65536, `},
		{"no gateway timeout", `"tunnel": {`, `"gateway": {"timeout": "0s"}, "tunnel": {`},
		{"no bridge mark", `"tunnel": {`, `"gateway": {"bridge_mark": 0}, "tunnel": {`},
		{"no unread pf checks", `"tunnel": {`, `"gateway": {"pf_unread": 0}, "tunnel": {`},
		{"a bridge mark of two bits", `"tunnel": {`, `"gateway": {"bridge_mark": 12288}, "tunnel": {`},
		{"a relative route file", `"tunnel": {`, `"routes": {"file": "routes.json"}, "tunnel": {`},
		{"an unclean route file", `"tunnel": {`, `"routes": {"file": "/etc/writ/../routes.json"}, "tunnel": {`},
		{"no route entries", `"tunnel": {`, `"routes": {"max": 0}, "tunnel": {`},
		{"too many route entries", `"tunnel": {`, `"routes": {"max": 4097}, "tunnel": {`},
		{"the main table", `"tunnel": {`, `"routes": {"table": 254}, "tunnel": {`},
		{"table zero", `"tunnel": {`, `"routes": {"table": 0}, "tunnel": {`},
		{"rule priority zero", `"tunnel": {`, `"routes": {"priority": 0}, "tunnel": {`},
		{"rule priority after main", `"tunnel": {`, `"routes": {"priority": 32766}, "tunnel": {`},
		{"a pid file outside run", `"tunnel": {`, `"routes": {"pid": "/tmp/writ.pid"}, "tunnel": {`},
		{"a lock outside run", `"tunnel": {`, `"routes": {"lock": "/var/writ.lock"}, "tunnel": {`},
		{"rule priority too low for the exit rules", `"tunnel": {`, `"routes": {"priority": 3}, "tunnel": {`},
		{"a loopback exit resolver", `"tunnel": {`, `"exit": {"resolvers": ["127.0.0.1"]}, "tunnel": {`},
		{"a link-local exit resolver", `"tunnel": {`, `"exit": {"resolvers": ["fe80::1"]}, "tunnel": {`},
		{"a multicast exit resolver", `"tunnel": {`, `"exit": {"resolvers": ["224.0.0.251"]}, "tunnel": {`},
		{"an exit resolver in the network", `"tunnel": {`, `"exit": {"resolvers": ["100.64.0.53"]}, "tunnel": {`},
		{"an anchor inside the network's IPv4 range", `{"url": "https://10.0.0.2:26660"}`, `{"url": "https://100.64.0.2:26660"}`},
		{"a reflector inside the network's IPv4 range", `"reflect": "10.0.0.1:26670"`, `"reflect": "100.100.0.1:26670"`},
		{"an unspecified exit resolver", `"tunnel": {`, `"exit": {"resolvers": ["0.0.0.0"]}, "tunnel": {`},
		{"no pool members", `"tunnel": {`, `"pool": {"max_members": 0}, "tunnel": {`},
		{"too many pool members", `"tunnel": {`, `"pool": {"max_members": 4097}, "tunnel": {`},
		{"a cookie secret rotated too often", `"tunnel": {`, `"pool": {"cookie_rotate": "5s"}, "tunnel": {`},
		{"a cookie secret kept too long", `"tunnel": {`, `"pool": {"cookie_rotate": "2h"}, "tunnel": {`},
		{"no cookies", `"tunnel": {`, `"pool": {"cookies_per_second": 0.5}, "tunnel": {`},
		{"no introductions", `"tunnel": {`, `"pool": {"introductions_per_second": 0}, "tunnel": {`},
		{"idle below a WireGuard rekey", `"tunnel": {`, `"pool": {"idle": "2m"}, "tunnel": {`},
		{"no introduction queue", `"tunnel": {`, `"pool": {"queue": 0}, "tunnel": {`},
		{"a huge introduction queue", `"tunnel": {`, `"pool": {"queue": 1025}, "tunnel": {`},
		{"a source share above the queue", `"tunnel": {`, `"pool": {"queue": 4, "queue_per_source": 5}, "tunnel": {`},
		{"no source share", `"tunnel": {`, `"pool": {"queue_per_source": 0}, "tunnel": {`},
		{"no source buckets", `"tunnel": {`, `"pool": {"buckets": 0}, "tunnel": {`},
		{"too many source buckets", `"tunnel": {`, `"pool": {"buckets": 65537}, "tunnel": {`},
		{"no source floor", `"tunnel": {`, `"pool": {"source_floor": 0}, "tunnel": {`},
		{"a floor above the rates", `"tunnel": {`, `"pool": {"source_floor": 21}, "tunnel": {`},
		{"fewer deny entries than members", `"tunnel": {`, `"pool": {"deny": 63}, "tunnel": {`},
		{"no member retry", `"tunnel": {`, `"member": {"retry": "0s"}, "tunnel": {`},
		{"a member retry ceiling below the retry", `"tunnel": {`, `"member": {"retry": "5s", "retry_max": "4s"}, "tunnel": {`},
		{"no member timeout", `"tunnel": {`, `"member": {"timeout": "0s"}, "tunnel": {`},
		{"member reintroductions too often", `"tunnel": {`, `"member": {"reintroduce": "5s"}, "tunnel": {`},
		{"member reintroductions within their timeout", `"tunnel": {`, `"member": {"reintroduce": "20s", "timeout": "30s"}, "tunnel": {`},
		{"a member stall below a WireGuard rekey", `"tunnel": {`, `"member": {"stall": "2m"}, "tunnel": {`},
		{"member directory queries too often", `"tunnel": {`, `"member": {"directory": "500ms"}, "tunnel": {`},
		{"no member leave time", `"tunnel": {`, `"member": {"leave_timeout": "0s"}, "tunnel": {`},
		{"no member handshakes at once", `"tunnel": {`, `"member": {"parallel": 0}, "tunnel": {`},
		{"too many member handshakes at once", `"tunnel": {`, `"member": {"parallel": 257}, "tunnel": {`},
		{"no resolver port", `"tunnel": {`, `"exit": {"resolver_port": 0}, "tunnel": {`},
		{"no inflight queries", `"tunnel": {`, `"exit": {"dns_inflight": 0}, "tunnel": {`},
		{"route state outside run", `"tunnel": {`, `"routes": {"state": "/var/writ.routes"}, "tunnel": {`},
		{"DNS on port 0", `"tunnel": {`, `"dns": {"port": 0}, "tunnel": {`},
		{"no DNS TTL", `"tunnel": {`, `"dns": {"ttl": "0s"}, "tunnel": {`},
		{"a fractional DNS TTL", `"tunnel": {`, `"dns": {"ttl": "1500ms"}, "tunnel": {`},
		{"a DNS TTL above an hour", `"tunnel": {`, `"dns": {"ttl": "61m"}, "tunnel": {`},
		{"no DNS TCP clients", `"tunnel": {`, `"dns": {"tcp_clients": 0}, "tunnel": {`},
		{"no DNS TCP idle time", `"tunnel": {`, `"dns": {"tcp_idle": "0s"}, "tunnel": {`},
		{"no resolver refresh", `"tunnel": {`, `"dns": {"refresh": "0s"}, "tunnel": {`},
		{"no bus budget", `"tunnel": {`, `"dns": {"bus_timeout": "0s"}, "tunnel": {`},
		{"a relative bus path", `"tunnel": {`, `"dns": {"bus": "bus"}, "tunnel": {`},
		{"a relative resolver directory", `"tunnel": {`, `"dns": {"resolver_dir": "resolver"}, "tunnel": {`},
		{"loopback DNS on a network address", `"tunnel": {`, `"dns": {"loopback": "192.0.2.1:54"}, "tunnel": {`},
		{"loopback DNS on the unspecified address", `"tunnel": {`, `"dns": {"loopback": "0.0.0.0:54"}, "tunnel": {`},
		{"loopback DNS on a mapped address", `"tunnel": {`, `"dns": {"loopback": "[::ffff:127.0.0.1]:54"}, "tunnel": {`},
		{"loopback DNS with a zone", `"tunnel": {`, `"dns": {"loopback": "[::1%lo0]:54"}, "tunnel": {`},
		{"loopback DNS without a port", `"tunnel": {`, `"dns": {"loopback": "127.0.0.1"}, "tunnel": {`},
		{"loopback DNS on port 0", `"tunnel": {`, `"dns": {"loopback": "127.0.0.1:0"}, "tunnel": {`},
		{"loopback DNS on a port any user may bind", `"tunnel": {`, `"dns": {"loopback": "127.0.0.1:1024"}, "tunnel": {`},
		{"loopback DNS by name", `"tunnel": {`, `"dns": {"loopback": "localhost:54"}, "tunnel": {`},
		{"no accept pause", `"tunnel": {`, `"dns": {"accept_pause": "0s"}, "tunnel": {`},
		{"a parent wait within the bus budget", `"tunnel": {`, `"dns": {"bus_timeout": "5s"}, "tunnel": {`},
		{"a status socket directly in run", `"tunnel": {`, `"status": {"socket": "` + RunDir + `status.sock"}, "tunnel": {`},
		{"a status socket outside run", `"tunnel": {`, `"status": {"socket": "/tmp/writ/status.sock"}, "tunnel": {`},
		{"a status socket two levels below run", `"tunnel": {`, `"status": {"socket": "` + RunDir + `writ/a/status.sock"}, "tunnel": {`},
		{"an unclean status socket", `"tunnel": {`, `"status": {"socket": "` + RunDir + `writ/../writ/status.sock"}, "tunnel": {`},
		{"a relative status socket", `"tunnel": {`, `"status": {"socket": "writ/status.sock"}, "tunnel": {`},
		{"no status clients", `"tunnel": {`, `"status": {"max_clients": 0}, "tunnel": {`},
		{"too many status clients", `"tunnel": {`, `"status": {"max_clients": 65}, "tunnel": {`},
		{"no status timeout", `"tunnel": {`, `"status": {"timeout": "0s"}, "tunnel": {`},
		{"no status refresh", `"tunnel": {`, `"status": {"refresh": "0s"}, "tunnel": {`},
		{"no status write time", `"tunnel": {`, `"status": {"write": "0s"}, "tunnel": {`},
		{"no online threshold", `"tunnel": {`, `"status": {"online": "0s"}, "tunnel": {`},
		{"an online threshold in parts of a second", `"tunnel": {`, `"status": {"online": "90500ms"}, "tunnel": {`},
		{"a status write longer than the answer", `"tunnel": {`, `"status": {"timeout": "1s", "write": "2s"}, "tunnel": {`},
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

func TestStatusSocket(t *testing.T) {
	for _, c := range []struct{ name, field, want string }{
		{"default", ``, RunDir + "writ-agent/status.sock"},
		{"off", `"status": {"socket": ""}, `, ""},
		{"another directory below run", `"status": {"socket": "` + RunDir + `writ/s.sock"}, `, RunDir + "writ/s.sock"},
	} {
		cfg, err := Load(write(t, strings.Replace(sample, `"tunnel": {`, c.field+`"tunnel": {`, 1)))
		if err != nil || cfg.Status.Socket != c.want || cfg.Status.MaxClients != 4 || time.Duration(cfg.Status.Timeout) != 2*time.Second || time.Duration(cfg.Status.Write) != 200*time.Millisecond || cfg.Status.User != "" || time.Duration(cfg.Status.Refresh) != time.Second || time.Duration(cfg.Status.Online) != 3*time.Minute {
			t.Fatalf("%s: %+v %v", c.name, cfg.Status, err)
		}
	}
}

func TestLoadAnchorCount(t *testing.T) {
	two := `[{"url": "https://10.0.0.1:26660", "reflect": "10.0.0.1:26670"}, {"url": "https://10.0.0.2:26660"}]`
	for _, c := range []struct {
		name    string
		anchors string
		want    int
	}{
		{"none", `[]`, 0},
		{"one", `[{"url": "https://10.0.0.1:26660"}]`, 1},
		{"two", two, 2},
		{"four", `[{"url": "https://10.0.0.1:26660"}, {"url": "https://10.0.0.2:26660"}, {"url": "https://10.0.0.3:26660"}, {"url": "https://10.0.0.4:26660"}]`, 4},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := Load(write(t, strings.Replace(sample, two, c.anchors, 1)))
			switch {
			case c.want == 0 && err == nil:
				t.Fatal("accepted")
			case c.want > 0 && (err != nil || len(got.Anchors) != c.want):
				t.Fatalf("%d anchors: %v", len(got.Anchors), err)
			}
		})
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestLoadPinnedKey(t *testing.T) {
	pub := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	key := fmt.Sprintf(`{"url": "https://10.0.0.2:26660", "key": {"alg": "ed25519", "public": "%x"}}`, []byte(pub))
	c, err := Load(write(t, strings.Replace(sample, `{"url": "https://10.0.0.2:26660"}`, key, 1)))
	if err != nil || c.Anchors[1].Key == nil || c.Anchors[0].Key != nil {
		t.Fatalf("a pinned anchor key: %v", err)
	}
}

func TestGatewayOnLinuxAndMac(t *testing.T) {
	_, err := Load(write(t, strings.Replace(sample, `"tunnel": {`, `"gateway": {"enabled": true}, "tunnel": {`, 1)))
	if (err == nil) != (runtime.GOOS == "linux" || runtime.GOOS == "darwin") {
		t.Fatalf("a gateway on %s: %v", runtime.GOOS, err)
	}
	state := RunDir + "writ-agent.forwarding"
	for _, c := range []struct {
		name string
		goos string
		g    Gateway
		want bool
	}{
		{"Linux", "linux", Gateway{Enabled: true, SNAT: true, State: state}, true},
		{"Linux without translation", "linux", Gateway{Enabled: true, State: state}, true},
		{"macOS", "darwin", Gateway{Enabled: true, SNAT: true, State: state}, true},
		{"macOS without translation", "darwin", Gateway{Enabled: true, State: state}, false},
		{"macOS off without translation", "darwin", Gateway{State: state}, true},
		{"another system", "freebsd", Gateway{Enabled: true, SNAT: true, State: state}, false},
		{"another system off", "freebsd", Gateway{SNAT: true, State: state}, true},
		{"state outside the run directory", "darwin", Gateway{Enabled: true, SNAT: true, State: "/tmp/writ-agent.forwarding"}, false},
		{"state not clean", "darwin", Gateway{Enabled: true, SNAT: true, State: RunDir + "x/../writ-agent.forwarding"}, false},
		{"state off and outside", "darwin", Gateway{State: "/etc/writ/f"}, false},
	} {
		if got := c.g.valid(c.goos); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	c, err := Load(write(t, sample))
	if err != nil || c.Gateway.Enabled || !c.Gateway.SNAT {
		t.Fatalf("defaults %+v %v", c.Gateway, err)
	}
}

func TestRunDirExists(t *testing.T) {
	c := Default()
	if info, err := os.Stat(RunDir); err != nil || !info.IsDir() {
		t.Fatalf("the run directory of this system is missing: %v", err)
	}
	if defaultRun != RunDir && filepath.Dir(filepath.Clean(defaultRun)) != filepath.Clean(RunDir) {
		t.Fatalf("%s is neither the run directory nor one level below it", defaultRun)
	}
	for _, p := range []string{c.Routes.Pid, c.Routes.Lock, c.Routes.State} {
		if filepath.Dir(p) != filepath.Clean(defaultRun) {
			t.Fatalf("%s is outside %s", p, defaultRun)
		}
	}
	if filepath.Dir(c.Gateway.State) != filepath.Clean(defaultRun) || runtime.GOOS == "linux" && defaultRun != "/run/writ-agent/" {
		t.Fatalf("the runtime files of the unit are outside its RuntimeDirectory: %s %s", c.Gateway.State, c.Routes.Pid)
	}
}

func TestKernelTimeoutBelowPrivsep(t *testing.T) {
	c, err := Load(write(t, sample))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("the sample itself: %v", err)
	}
	k := c
	k.Routes.Kernel = c.Privsep.Timeout
	if err := k.Validate(); err == nil {
		t.Fatal("the parent may wait on the kernel as long as the child waits on the parent")
	}
	e := c
	e.Tunnel.Endpoints = 8
	if err := e.Validate(); err == nil {
		t.Fatal("a tiny endpoint cache accepted")
	}
}

func TestLoadMember(t *testing.T) {
	noTrust := strings.Replace(sample, `"trust_height": 7, "trust_hash": "`+"0101010101010101010101010101010101010101010101010101010101010101"+`"`, `"trust_height": 0`, 1)
	if noTrust == sample {
		t.Fatal("the sample's trust did not change")
	}
	c, err := LoadMember(write(t, noTrust), 42, [32]byte{0xab})
	if err != nil || c.Light.TrustHeight != 42 || must(c.Light.Hash())[0] != 0xab || time.Duration(c.Member.Retry) != time.Second ||
		time.Duration(c.Member.Stall) != 4*time.Minute || c.Member.Parallel != 8 {
		t.Fatalf("%+v %v", c.Member, err)
	}
	if _, err := LoadMember(write(t, noTrust), 1<<63, [32]byte{1}); err == nil {
		t.Fatal("a trust height above int64 accepted")
	}
	if _, err := LoadMember(write(t, noTrust), 0, [32]byte{1}); err == nil {
		t.Fatal("no trust height accepted")
	}
	for _, ka := range []string{"0s", "61s"} {
		if _, err := LoadMember(write(t, strings.Replace(noTrust, `"tunnel": {`, `"tunnel": {"keepalive": "`+ka+`", `, 1)), 42, [32]byte{1}); err == nil {
			t.Fatalf("a member with keepalive %s accepted", ka)
		}
	}
	short := strings.Replace(noTrust, `"tunnel": {`, `"member": {"stall": "200s"}, "tunnel": {`, 1)
	if _, err := LoadMember(write(t, short), 42, [32]byte{1}); err == nil {
		t.Fatal("a member stall within a rekey and a keepalive accepted")
	}
	if _, err := LoadMember(write(t, strings.Replace(short, `"tunnel": {`, `"tunnel": {"keepalive": "20s", `, 1)), 42, [32]byte{1}); err != nil {
		t.Fatalf("a member stall beyond a rekey and its keepalive: %v", err)
	}
	if _, err := Load(write(t, strings.Replace(sample, `"tunnel": {`, `"tunnel": {"keepalive": "0s", `, 1))); err != nil {
		t.Fatalf("a node without keepalive: %v", err)
	}
}

func TestRelayLimits(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*Relay)
		ok   bool
	}{
		{"defaults", func(*Relay) {}, true},
		{"a hello rate below 1", func(r *Relay) { r.Relay.HelloRate, r.Relay.Buckets, r.Relay.SourceFloor = 0.5, 1, 0.1 }, false},
		{"a hello rate of 1", func(r *Relay) { r.Relay.HelloRate, r.Relay.Buckets, r.Relay.SourceFloor = 1, 1, 0.1 }, true},
		{"a registration rate below 1", func(r *Relay) { r.Relay.RegisterRate, r.Relay.SourceShare = 0.5, 1 }, false},
		{"a node packet rate below 1", func(r *Relay) { r.Relay.NodeRate = 0.5 }, false},
		{"a registration share below one per second", func(r *Relay) { r.Relay.RegisterRate, r.Relay.SourceShare = 15, 1.0/16 }, false},
		{"no buckets", func(r *Relay) { r.Relay.Buckets = 0 }, false},
		{"too many buckets", func(r *Relay) { r.Relay.Buckets, r.Relay.SourceFloor = 1<<16+1, 0.01 }, false},
		{"the most buckets", func(r *Relay) { r.Relay.Buckets, r.Relay.SourceFloor = 1<<16, 0.1 }, true},
		{"no share", func(r *Relay) { r.Relay.SourceShare = 0 }, false},
		{"a share above the whole", func(r *Relay) { r.Relay.SourceShare = 1.5 }, false},
		{"the whole rate as a share", func(r *Relay) { r.Relay.SourceShare = 1 }, true},
		{"no floor", func(r *Relay) { r.Relay.SourceFloor = 0 }, false},
		{"floors above four times the hello rate", func(r *Relay) { r.Relay.SourceFloor = 2.5 }, false},
		{"floors at four times the hello rate", func(r *Relay) { r.Relay.SourceFloor = float64(4*2000) / 4096 }, true},
		{"a trusting period of an anchor's tenure", func(r *Relay) { r.Light.TrustPeriod = Duration(720 * time.Hour) }, true},
		{"a trusting period beyond an anchor's tenure", func(r *Relay) { r.Light.TrustPeriod = Duration(720*time.Hour + time.Second) }, false},
	} {
		r := DefaultRelay()
		r.Genesis, r.Dir, r.Anchors = "/etc/writ/genesis.json", "/var/lib/writ-relay", []Anchor{{URL: "https://10.0.0.1:26660"}}
		r.Light.TrustHeight, r.Light.TrustHash = 1, strings.Repeat("ab", 32)
		c.edit(&r)
		if err := r.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
