//go:build live

package clientroute

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/params"
)

const sendEnv = "WRIT_LIVE_SEND"

func TestMain(m *testing.M) {
	if v := os.Getenv(sendEnv); v != "" {
		f := strings.Fields(v)
		d := net.Dialer{Timeout: time.Second}
		if len(f) > 2 {
			d.Control = func(_, _ string, c syscall.RawConn) error {
				var err error
				c.Control(func(fd uintptr) {
					err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, f[2])
				})
				return err
			}
		}
		c, err := d.Dial(f[0], f[1])
		if err == nil {
			_, err = c.Write([]byte("ping"))
			c.Close()
		}
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func sends(t *testing.T, uid uint32, args ...string) bool {
	t.Helper()
	c := exec.Command(os.Args[0], "-test.run", "^$")
	c.Env = append(os.Environ(), sendEnv+"="+strings.Join(args, " "))
	c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	out, err := c.CombinedOutput()
	t.Logf("uid %d %v: %v %s", uid, args, err, strings.TrimSpace(string(out)))
	return err == nil
}

func TestLiveExitRules(t *testing.T) {
	ip(t, "link", "add", "lan9", "type", "dummy")
	ip(t, "link", "set", "lan9", "up")
	ip(t, "addr", "add", "192.0.2.10/24", "dev", "lan9")
	ip(t, "route", "add", "100.64.0.0/11", "via", "192.0.2.1", "dev", "lan9")
	ip(t, "route", "add", "default", "via", "192.0.2.1", "dev", "lan9", "metric", "500")
	ip(t, "-6", "addr", "add", "2001:db8:9::10/64", "dev", "lan9", "nodad")
	ip(t, "-6", "route", "add", "default", "via", "2001:db8:9::1", "dev", "lan9", "metric", "500")
	ip(t, "link", "add", "vbr0", "type", "bridge")
	ip(t, "link", "set", "vbr0", "up")
	ip(t, "addr", "add", "172.30.0.1/24", "dev", "vbr0")
	ip(t, "link", "add", "cveth0", "type", "veth", "peer", "name", "cveth1")
	defer exec.Command("ip", "link", "del", "cveth0").Run()
	ip(t, "link", "set", "cveth0", "master", "vbr0")
	ip(t, "link", "set", "cveth0", "up")
	ip(t, "link", "add", "pbr0", "type", "bridge")
	ip(t, "link", "add", "port9", "type", "dummy")
	ip(t, "link", "set", "port9", "master", "pbr0")
	ip(t, "link", "set", "port9", "up")
	ip(t, "link", "set", "pbr0", "up")
	ip(t, "addr", "add", "172.31.0.1/24", "dev", "pbr0")
	defer exec.Command("ip", "link", "del", "vbr0").Run()
	defer exec.Command("ip", "link", "del", "pbr0").Run()
	defer exec.Command("ip", "link", "del", "port9").Run()
	defer exec.Command("ip", "link", "del", "lan9").Run()
	n := link(t)
	defer exec.Command("ip", "link", "del", "writ0").Run()
	c := &Config{Table: 0x7772, Priority: 5100, UID: 991, State: t.TempDir() + "/state", Root: "/proc/sys", Sys: "/sys", Timeout: 5 * time.Second,
		Interface: "writ0", Network: params.ULA{0xfd, 1, 2, 3, 4, 5}, DNSPort: 53, BridgeMark: 0x2000}
	os.WriteFile("/proc/sys/net/ipv4/ip_unprivileged_port_start", []byte("1024"), 0)
	if err := Apply(c, &Want{Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}); err != nil {
		t.Fatal(err)
	}
	out, _ := exec.Command("nft", "list", "ruleset").CombinedOutput()
	t.Logf("%s", out)
	if sends(t, 65534, "udp", "100.64.1.1:9") {
		t.Error("the network's address left by the LAN")
	}
	if sends(t, 65534, "udp", "10.1.2.3:9", "lan9") {
		t.Error("a socket bound to the LAN reached a chosen prefix")
	}
	if !sends(t, 991, "udp", "10.1.2.3:9", "lan9") {
		t.Error("the agent's own bound socket was blocked")
	}
	if !sends(t, 65534, "udp", "198.51.100.9:9") {
		t.Error("an unchosen destination was blocked without exit")
	}
	w := &Want{Prefixes: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}, Exit: true, Link: n, V4: netip.MustParseAddr("100.64.0.9"),
		V6: netip.MustParseAddr("fd01:203:405::9")}
	if err := Apply(c, w); err != nil {
		t.Fatal(err)
	}
	if ok, err := Settled(c, w.Prefixes, true); err != nil || !ok {
		t.Fatalf("settled %v %v", ok, err)
	}
	if sends(t, 65534, "udp", "198.51.100.9:9", "lan9") {
		t.Error("exit: a socket bound to the LAN left in the clear")
	}
	if !sends(t, 991, "udp", "198.51.100.9:9", "lan9") {
		t.Error("exit: the agent's own socket was blocked")
	}
	if !sends(t, 65534, "udp", "127.0.0.1:9") {
		t.Error("exit: loopback was blocked")
	}
	if sends(t, 65534, "udp", "[2001:db8:77::9]:9", "lan9") {
		t.Error("exit: an IPv6 socket bound to the LAN left in the clear")
	}
	if out, _ := exec.Command("ip", "route", "get", "172.30.0.5", "uid", "65534").CombinedOutput(); !strings.Contains(string(out), "dev vbr0") {
		t.Errorf("exit: a bridge without physical ports (containers) is not reached directly: %s", out)
	}
	if !sends(t, 65534, "udp", "172.30.0.5:9") {
		t.Error("exit: a bridge without physical ports (containers) was blocked")
	}
	if out, _ := exec.Command("ip", "route", "get", "172.31.0.5", "uid", "65534").CombinedOutput(); strings.Contains(string(out), "dev pbr0") {
		t.Errorf("exit: a bridge with a physical port is reached outside the tunnel: %s", out)
	}
	if sends(t, 65534, "udp", "172.31.0.5:9", "pbr0") {
		t.Error("exit: a socket bound to a bridge with a physical port left in the clear")
	}
	l, err := net.ListenPacket("udp", "100.64.0.9:53")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !sends(t, 65534, "udp", "9.9.9.9:53") {
		t.Error("exit: a DNS query was not redirected")
	}
	l.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if n, _, err := l.ReadFrom(buf); err != nil || string(buf[:n]) != "ping" {
		t.Errorf("exit: the redirected query did not reach the agent: %v", err)
	}
	l6, err := net.ListenPacket("udp", "[fd01:203:405::9]:53")
	if err != nil {
		t.Fatal(err)
	}
	defer l6.Close()
	if !sends(t, 65534, "udp", "[2001:4860::8888]:53") {
		t.Error("exit: an IPv6 DNS query was not redirected")
	}
	l6.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, _, err := l6.ReadFrom(buf); err != nil || string(buf[:n]) != "ping" {
		t.Errorf("exit: the redirected IPv6 query did not reach the agent: %v", err)
	}
	lt, err := net.Listen("tcp", "100.64.0.9:53")
	if err != nil {
		t.Fatal(err)
	}
	defer lt.Close()
	go func() {
		if c, err := lt.Accept(); err == nil {
			c.Close()
		}
	}()
	if !sends(t, 65534, "tcp", "9.9.9.9:53") {
		t.Error("exit: a DNS query over TCP was not redirected")
	}
	sends(t, 65534, "udp", "100.64.0.5:53")
	l.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, _, err := l.ReadFrom(buf); err == nil {
		t.Error("exit: a query to a resolver inside the network was redirected to the forwarder")
	}
	os.WriteFile("/proc/sys/net/ipv4/ip_unprivileged_port_start", []byte("0"), 0)
	if err := Apply(c, w); err != nil {
		t.Fatal(err)
	}
	if out, _ := exec.Command("nft", "list", "table", "inet", Exit).CombinedOutput(); strings.Contains(string(out), "dport 67") {
		t.Errorf("DHCP exemption kept while any user may bind low ports:\n%s", out)
	}
	if err := Apply(c, &Want{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := Settled(c, nil, false); err != nil || !ok {
		t.Fatalf("settled after none %v %v", ok, err)
	}
	if out, err := exec.Command("nft", "list", "table", "inet", Exit).CombinedOutput(); err == nil {
		t.Fatalf("the exit table outlived none:\n%s", out)
	}
	if !sends(t, 65534, "udp", "198.51.100.9:9") {
		t.Error("after none an ordinary destination stays blocked")
	}
}
