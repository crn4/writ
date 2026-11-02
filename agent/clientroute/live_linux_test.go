//go:build live

package clientroute

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/rtnl"
)

func ip(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func ipFails(args ...string) (string, bool) {
	out, err := exec.Command("ip", args...).CombinedOutput()
	return string(out), err != nil
}

func link(t *testing.T) uint32 {
	t.Helper()
	ip(t, "link", "add", "writ0", "type", "dummy")
	ip(t, "link", "set", "writ0", "up")
	ip(t, "addr", "add", "100.64.0.9/10", "dev", "writ0")
	ip(t, "-6", "addr", "add", "fd01:203:405::9/48", "dev", "writ0", "nodad")
	b, err := os.ReadFile("/sys/class/net/writ0/ifindex")
	if err != nil {
		t.Fatal(err)
	}
	var n uint32
	for _, c := range strings.TrimSpace(string(b)) {
		n = n*10 + uint32(c-'0')
	}
	return n
}

func TestLiveClientRoutes(t *testing.T) {
	c := &Config{Table: 0x7772, Priority: 5100, UID: 991, State: t.TempDir() + "/state", Root: "/proc/sys", Sys: "/sys", Timeout: 5 * time.Second, Interface: "writ0", BridgeMark: 0x2000, DNSPort: 53}
	os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte("1"), 0)
	w := &Want{Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16"), netip.MustParsePrefix("2001:db8::/32")}}
	if err := Apply(c, w); err != nil {
		t.Fatal(err)
	}
	shown := ip(t, "rule") + ip(t, "-6", "rule")
	t.Logf("%s", shown)
	if strings.Count(shown, "5100:\tnot from all uidrange 991-991 lookup 30578") != 2 {
		t.Fatal("the uid rules are missing")
	}
	if v, _ := read("/proc/sys/net/ipv4/conf/all/rp_filter"); v != "2" {
		t.Fatalf("rp_filter %s", v)
	}
	if out, failed := ipFails("route", "get", "10.1.2.3"); !failed || !strings.Contains(out, "unreachable") {
		t.Fatalf("a chosen prefix before the tunnel: %s", out)
	}
	if out, failed := ipFails("-6", "route", "get", "2001:db8::1"); !failed || !strings.Contains(out, "unreachable") {
		t.Fatalf("a chosen IPv6 prefix before the tunnel: %s", out)
	}
	if out, failed := ipFails("route", "get", "10.1.2.3", "uid", "991"); failed || strings.Contains(out, "writ0") {
		t.Fatalf("the child's own socket was caught: %s", out)
	}
	w.Link, w.V6 = link(t), netip.MustParseAddr("fd01:203:405::9")
	if err := Apply(c, w); err != nil {
		t.Fatal(err)
	}
	if out := ip(t, "route", "get", "10.1.2.3"); !strings.Contains(out, "dev writ0") {
		t.Fatalf("before the IPv4 pin a chosen IPv4 prefix must go into the tunnel, so replies to the child pass the reverse-path check: %s", out)
	}
	if out := ip(t, "-6", "route", "get", "2001:db8::1"); !strings.Contains(out, "dev writ0") || !strings.Contains(out, "src fd01:203:405::9") {
		t.Fatalf("IPv6 route: %s", out)
	}
	w.V4 = netip.MustParseAddr("100.64.0.9")
	if err := Apply(c, w); err != nil {
		t.Fatal(err)
	}
	if out := ip(t, "route", "get", "10.1.2.3"); !strings.Contains(out, "dev writ0") || !strings.Contains(out, "src 100.64.0.9") {
		t.Fatalf("IPv4 route: %s", out)
	}
	if out := ip(t, "route", "get", "10.2.0.1"); strings.Contains(out, "writ0") {
		t.Fatalf("an unchosen prefix went into the tunnel: %s", out)
	}
	table := ip(t, "route", "show", "table", "30578") + ip(t, "-6", "route", "show", "table", "30578")
	conn, err := rtnl.Dial(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	routes, rules, err := current(conn, c.Table)
	conn.Close()
	if err != nil {
		t.Fatal(err)
	}
	if o := Plan(c, w, routes, rules); !o.Empty() {
		t.Fatalf("a settled state plans changes: %+v\n%s", o, table)
	}
	ip(t, "route", "add", "10.9.0.0/16", "dev", "writ0", "table", "30578")
	if err := Apply(c, w); err != nil {
		t.Fatal(err)
	}
	if out := ip(t, "route", "show", "table", "30578"); strings.Contains(out, "10.9.0.0") {
		t.Fatalf("a foreign route stayed in the table: %s", out)
	}
	if ok, err := Settled(c, w.Prefixes, false); err != nil || !ok {
		t.Fatalf("settled %v %v", ok, err)
	}
	if ok, _ := Settled(c, w.Prefixes[:1], false); ok {
		t.Fatal("a prefix too many counted as settled")
	}
	ip(t, "link", "del", "writ0")
	if out, failed := ipFails("route", "get", "10.1.2.3"); !failed || !strings.Contains(out, "unreachable") {
		t.Fatalf("the tunnel gone, the prefix is not blocked: %s", out)
	}
	if out, failed := ipFails("-6", "route", "get", "2001:db8::1"); !failed || !strings.Contains(out, "unreachable") {
		t.Fatalf("the tunnel gone, the IPv6 prefix is not blocked: %s", out)
	}
	if err := Apply(c, &Want{}); err != nil {
		t.Fatal(err)
	}
	if out := ip(t, "rule") + ip(t, "-6", "rule"); strings.Contains(out, "30578") {
		t.Fatalf("rules after clearing: %s", out)
	}
	if out := ip(t, "route", "show", "table", "30578") + ip(t, "-6", "route", "show", "table", "30578"); strings.TrimSpace(out) != "" {
		t.Fatalf("routes after clearing: %s", out)
	}
	if v, _ := read("/proc/sys/net/ipv4/conf/all/rp_filter"); v != "1" {
		t.Fatalf("rp_filter not restored: %s", v)
	}
	if err := Apply(c, &Want{}); err != nil {
		t.Fatal(err)
	}
}
