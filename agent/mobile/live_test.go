//go:build stand

package mobile

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/clock"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func liveLog(format string, args ...any) {
	fmt.Fprintf(os.Stderr, time.Now().UTC().Format("15:04:05.000")+" "+format+"\n", args...)
}

func liveStatus(c *Core) string {
	st := c.Status()
	st.Log = nil
	b, _ := json.Marshal(st)
	return string(b)
}

func dialable(n *netstack.Net, to string, wait time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	c, err := n.DialContext(ctx, "tcp", to)
	if err != nil {
		return false
	}
	c.SetDeadline(time.Now().Add(wait))
	fmt.Fprintf(c, "GET / HTTP/1.0\r\n\r\n")
	buf := make([]byte, 512)
	k, _ := c.Read(buf)
	c.Close()
	return strings.HasPrefix(string(buf[:k]), "HTTP/")
}

func TestLivePhone(t *testing.T) {
	dir, mode := os.Getenv("PHONE_LIVE"), os.Getenv("PHONE_MODE")
	if dir == "" {
		t.Skip("PHONE_LIVE names the phone's directory, PHONE_MODE keys|sign|run")
	}
	keysPath := filepath.Join(dir, "keys")
	switch mode {
	case "keys":
		if _, err := os.Stat(keysPath); err != nil {
			if err := os.WriteFile(keysPath, must(Generate()), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		p := must(PublicKeys(must(os.ReadFile(keysPath))))
		fmt.Printf("node %s\nwireguard %s\n", p.Node, p.WireGuard)
	case "sign":
		draft := os.Getenv("PHONE_DRAFT")
		b, k := must(os.ReadFile(filepath.Join(dir, "bundle"))), must(os.ReadFile(keysPath))
		fmt.Println(must(Describe(b, must(os.ReadFile(draft)))))
		if err := os.WriteFile(draft+".b64", must(Sign(b, k, must(os.ReadFile(draft)))), 0o600); err != nil {
			t.Fatal(err)
		}
	case "run":
		liveRun(t, dir)
	default:
		t.Fatalf("PHONE_MODE %q", mode)
	}
}

func liveRun(t *testing.T, dir string) {
	b, k := must(os.ReadFile(filepath.Join(dir, "bundle"))), must(os.ReadFile(keysPath(dir)))
	data := filepath.Join(dir, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(data, GatewaysFile))
	addr := address(t, b, k)
	v4 := netip.MustParseAddr(os.Getenv("PHONE_IPV4"))
	gw, target, other := os.Getenv("PHONE_GATEWAY"), os.Getenv("PHONE_TARGET"), os.Getenv("PHONE_OTHER")
	var tn *netstack.Net
	c, err := start(data, b, k, func(mtu int) (tun.Device, error) {
		td, n, err := netstack.CreateNetTUN([]netip.Addr{addr, v4}, nil, mtu)
		tn = n
		return td, err
	}, conn.NewStdNetBind(), clock.System{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Stop()
	defer func() {
		for _, l := range c.Status().Log {
			liveLog("log %s", l)
		}
	}()
	begin := time.Now()
	for !c.Status().Fresh {
		if time.Since(begin) > 5*time.Minute {
			t.Fatalf("not fresh: %s", liveStatus(c))
		}
		time.Sleep(time.Second)
	}
	liveLog("fresh after %v: %s", time.Since(begin).Round(time.Millisecond), liveStatus(c))
	host := func(a string) string { return net.JoinHostPort(a, "3000") }
	choose := func(gateways ...string) {
		if err := os.WriteFile(filepath.Join(data, GatewaysFile), []byte(gatewaysJSON(gateways...)), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := c.Reload(); err != nil {
			t.Fatal(err)
		}
	}
	try := func(what, to string, want bool, limit time.Duration) {
		start := time.Now()
		for {
			got := dialable(tn, host(to), 2*time.Second)
			if got == want {
				liveLog("%s: %v after %v", what, got, time.Since(start).Round(time.Millisecond))
				return
			}
			if time.Since(start) > limit {
				t.Errorf("%s: %v, want %v; %s", what, got, want, liveStatus(c))
				return
			}
		}
	}
	try("no choice: the host behind the gateway", target, false, 6*time.Second)
	if st := c.Status(); st.Registered {
		t.Errorf("registered without a choice: %s", liveStatus(c))
	}
	choose(gw)
	try("chosen: the host behind the gateway through the relay", target, true, 30*time.Second)
	liveLog("chosen: %s", liveStatus(c))
	try("chosen: a host on the Route outside the Allow", other, false, 6*time.Second)
	stats := must(c.tun.Stats(nil))
	for _, s := range stats {
		liveLog("peer %x endpoint %s rx %d tx %d", s.WireGuard[:4], s.Endpoint, s.Rx, s.Tx)
	}
	choose()
	try("choice removed: the host behind the gateway", target, false, 10*time.Second)
	time.Sleep(3 * time.Second)
	liveLog("choice removed: %s", liveStatus(c))
	choose(gw)
	try("chosen again", target, true, 30*time.Second)
	if hold, err := time.ParseDuration(os.Getenv("PHONE_HOLD")); err == nil {
		liveLog("holding %v with the choice", hold)
		end := time.Now().Add(hold)
		for time.Now().Before(end) {
			ok := dialable(tn, host(target), 3*time.Second)
			liveLog("hold: reached %v, registered %v", ok, c.Status().Registered)
			time.Sleep(20 * time.Second)
		}
	}
}

func keysPath(dir string) string { return filepath.Join(dir, "keys") }
