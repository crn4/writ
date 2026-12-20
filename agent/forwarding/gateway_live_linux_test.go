//go:build live

package forwarding

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/crn4/writ/agent/netcfg"
	"github.com/crn4/writ/agent/tunnel"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/filter"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
	"github.com/crn4/writ/state"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

const (
	gatewayID  state.FID = 1
	clientID   state.FID = 2
	lanEnv               = "WRIT_LAN_SERVER"
	lanAddr              = "192.168.77.10"
	lanSide              = "192.168.77.1"
	gwPort               = 51820
	clientPort           = 51900
)

var liveNetwork = params.ULA{0xfd, 1, 2, 3, 4, 5}

type viaPolicy struct{}

func (viaPolicy) Permitted(state.FID, state.FID, uint8, uint16) bool { return false }

func (viaPolicy) PermittedVia(src, gw state.FID, a *[16]byte, size uint8, proto uint8, port uint16) bool {
	inLAN := size == 4 && a[0] == 192 && a[1] == 168 && a[2] == 77
	return src == clientID && gw == gatewayID && inLAN && (proto == 6 && port == 443 || proto == 17 && (port == 7 || port == 9) || proto == 1)
}

type spy struct {
	*filter.Filter
	t *testing.T
}

func (s spy) Outbound(b []byte) bool {
	ok := s.Filter.Outbound(b)
	if len(b) > 20 && b[0]>>4 == 4 && b[9] == 1 {
		s.t.Logf("outbound ICMP type %d from %v to %v: %v (%x)", b[20], net.IP(b[12:16]), net.IP(b[16:20]), ok, b[20:min(len(b), 56)])
	}
	return ok
}

type sniff struct {
	tun.Device
	unreachable chan struct{}
}

func (s *sniff) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := b[offset:]
		if len(p) > 20 && p[0]>>4 == 4 && p[9] == 1 && p[20] == 3 {
			select {
			case s.unreachable <- struct{}{}:
			default:
			}
		}
	}
	return s.Device.Write(bufs, offset)
}

type endpoints map[[32]byte]string

func (e endpoints) Endpoint(k *[32]byte) (string, bool) { s, ok := e[*k]; return s, ok }

func TestMain(m *testing.M) {
	if os.Getenv(lanEnv) != "" {
		lanServer()
		return
	}
	os.Exit(m.Run())
}

func lanServer() {
	l, err := net.Listen("tcp", lanAddr+":443")
	if err != nil {
		panic(err)
	}
	u, err := net.ListenPacket("udp", lanAddr+":7")
	if err != nil {
		panic(err)
	}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := u.ReadFrom(buf)
			if err != nil {
				return
			}
			u.WriteTo(buf[:n], from)
		}
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			io.Copy(c, c)
		}()
	}
}

func run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return string(out)
}

func key(t *testing.T) (*ecdh.PrivateKey, [32]byte) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k, [32]byte(k.PublicKey().Bytes())
}

func nodeAddr(n state.FID) [16]byte { return [16]byte{0xfd, 1, 2, 3, 4, 5, 15: byte(n)} }

func TestLiveGateway(t *testing.T) {
	os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("0"), 0)
	os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte("1"), 0)
	os.WriteFile("/proc/sys/net/ipv4/conf/default/rp_filter", []byte("1"), 0)
	run(t, "ip", "netns", "add", "lan")
	run(t, "ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1")
	run(t, "ip", "link", "set", "veth1", "netns", "lan")
	run(t, "ip", "addr", "add", lanSide+"/24", "dev", "veth0")
	run(t, "ip", "link", "set", "veth0", "up")
	run(t, "ip", "netns", "exec", "lan", "ip", "addr", "add", lanAddr+"/24", "dev", "veth1")
	run(t, "ip", "netns", "exec", "lan", "ip", "link", "set", "veth1", "up")
	run(t, "ip", "netns", "exec", "lan", "ip", "link", "set", "lo", "up")
	run(t, "ip", "netns", "add", "other")
	run(t, "ip", "link", "add", "veth2", "type", "veth", "peer", "name", "veth3")
	run(t, "ip", "link", "set", "veth3", "netns", "other")
	run(t, "ip", "addr", "add", "192.168.88.1/24", "dev", "veth2")
	run(t, "ip", "link", "set", "veth2", "up")
	run(t, "ip", "netns", "exec", "other", "ip", "addr", "add", "192.168.88.10/24", "dev", "veth3")
	run(t, "ip", "netns", "exec", "other", "ip", "link", "set", "veth3", "up")
	run(t, "ip", "netns", "exec", "other", "ip", "route", "add", "192.168.77.0/24", "via", "192.168.88.1")
	run(t, "ip", "netns", "exec", "lan", "ip", "route", "add", "192.168.88.0/24", "via", lanSide)
	run(t, "ip", "link", "add", "br9", "type", "bridge")
	run(t, "ip", "link", "set", "br9", "up")
	for _, ns := range []string{"vma", "vmb"} {
		run(t, "ip", "netns", "add", ns)
		run(t, "ip", "link", "add", ns+"0", "type", "veth", "peer", "name", ns+"1")
		run(t, "ip", "link", "set", ns+"0", "master", "br9")
		run(t, "ip", "link", "set", ns+"0", "up")
		run(t, "ip", "link", "set", ns+"1", "netns", ns)
		run(t, "ip", "netns", "exec", ns, "ip", "link", "set", ns+"1", "up")
	}
	run(t, "ip", "netns", "exec", "vma", "ip", "addr", "add", "192.168.99.1/24", "dev", "vma1")
	run(t, "ip", "netns", "exec", "vmb", "ip", "addr", "add", "192.168.99.2/24", "dev", "vmb1")
	run(t, "ip", "link", "add", "br8", "type", "bridge")
	run(t, "ip", "link", "set", "br8", "up")
	run(t, "ip", "netns", "add", "vmc")
	run(t, "ip", "link", "add", "vmc0", "type", "veth", "peer", "name", "vmc1")
	run(t, "ip", "link", "set", "vmc0", "master", "br8")
	run(t, "ip", "link", "set", "vmc0", "up")
	run(t, "ip", "link", "set", "vmc1", "netns", "vmc")
	run(t, "ip", "netns", "exec", "vmc", "ip", "link", "set", "vmc1", "up")
	run(t, "ip", "netns", "exec", "vmc", "ip", "addr", "add", "192.168.98.2/24", "dev", "vmc1")
	run(t, "ip", "netns", "exec", "vmc", "ip", "route", "add", "192.168.99.0/24", "via", "192.168.98.1")
	run(t, "ip", "addr", "add", "192.168.99.254/24", "dev", "br9")
	run(t, "ip", "addr", "add", "192.168.98.1/24", "dev", "br8")
	run(t, "ip", "netns", "exec", "vma", "ip", "route", "add", "192.168.98.0/24", "via", "192.168.99.254")
	run(t, "ip", "link", "add", "hooka", "type", "veth", "peer", "name", "hookb")
	run(t, "ip", "link", "set", "hooka", "master", "br9")
	run(t, "ip", "link", "set", "hooka", "up")
	run(t, "ip", "addr", "add", "192.168.97.1/24", "dev", "hookb")
	run(t, "ip", "link", "set", "hookb", "up")
	run(t, "ip", "netns", "exec", "vma", "ip", "addr", "add", "192.168.97.5/24", "dev", "vma1")
	run(t, "ip", "netns", "exec", "other", "ip", "route", "add", "192.168.97.0/24", "via", "192.168.88.1")
	run(t, "ip", "netns", "exec", "vma", "ip", "route", "add", "192.168.88.0/24", "via", "192.168.97.1")
	srv := exec.Command("ip", "netns", "exec", "lan", os.Args[0])
	srv.Env = append(os.Environ(), lanEnv+"=1")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Process.Kill()
	t.Logf("local routes for the LAN: %s", run(t, "ip", "route", "show", "table", "local"))

	td, err := tun.CreateTUN("writ0", 1280)
	if err != nil {
		t.Fatal(err)
	}
	if err := netcfg.Up("writ0"); err != nil {
		t.Fatal(err)
	}
	gw6, gw4 := netip.AddrFrom16(nodeAddr(gatewayID)), netip.MustParseAddr("100.64.0.1")
	for _, p := range []netip.Prefix{netip.PrefixFrom(gw6, 48), netip.PrefixFrom(gw4, 10)} {
		if err := netcfg.Add("writ0", p); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"bridge-nf-call-iptables", "bridge-nf-call-ip6tables"} {
		if v, _ := read("/proc/sys/net/bridge/" + f); v != "1" {
			t.Fatalf("br_netfilter is not on (%s %q): the bridge checks would prove nothing", f, v)
		}
	}
	in, err := Install(&Config{Interface: "writ0", Network: liveNetwork, MTU: 1280, SNAT: true, Mark: 0x2000}, t.TempDir()+"/state", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Remove()

	gwKey, gwPub := key(t)
	clKey, clPub := key(t)
	start := time.Now()
	flt, err := filter.New(filter.Config{Capacity: 1024, PerPeer: 64, IdleTCP: time.Minute, IdleTCPClosed: time.Minute, IdleUDP: time.Minute, IdleICMP: time.Minute,
		Fragments: 64, FragPeer: 16, FragIdle: 5 * time.Second}, func() int64 { return int64(time.Since(start)) })
	if err != nil {
		t.Fatal(err)
	}
	gt, err := tunnel.New(td, conn.NewStdNetBind(), tunnel.Config{PrivateKey: [32]byte(gwKey.Bytes()), ListenPort: gwPort}, spy{flt, t},
		endpoints{clPub: fmt.Sprintf("127.0.0.1:%d", clientPort)}, device.NewLogger(device.LogLevelError, "gw: "))
	if err != nil {
		t.Fatal(err)
	}
	locals := []netip.Addr{netip.MustParseAddr(lanSide)}
	connected := []op.Prefix{{Addr: [16]byte{192, 168, 77}, Size: 4, Bits: 24}}
	routes := []op.Prefix{{Addr: [16]byte{192, 168, 77}, Size: 4, Bits: 24}}
	fw, err := filter.NewForward(liveNetwork, locals, connected, routes)
	if err != nil {
		t.Fatal(err)
	}
	gt.PrepareForward(fw)
	plan := &dataplane.Config{Self: gatewayID, IPv6: nodeAddr(gatewayID), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 1},
		Peers: []dataplane.Peer{{Node: clientID, WireGuard: clPub, IPv6: nodeAddr(clientID), HasIPv4: true, IPv4: [4]byte{100, 64, 0, 2}}}}
	plan.Index()
	if err := gt.Apply(plan, viaPolicy{}); err != nil {
		t.Fatal(err)
	}

	ctd, cnet, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("100.64.0.2"), netip.AddrFrom16(nodeAddr(clientID))}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	seen := &sniff{Device: ctd, unreachable: make(chan struct{}, 1)}
	cdev := device.NewDevice(seen, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, "client: "))
	defer cdev.Close()
	if err := cdev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\npublic_key=%s\nendpoint=127.0.0.1:%d\nallowed_ip=100.64.0.1/32\nallowed_ip=192.168.77.0/24\npersistent_keepalive_interval=1\n",
		hex.EncodeToString(clKey.Bytes()), clientPort, hex.EncodeToString(gwPub[:]), gwPort)); err != nil {
		t.Fatal(err)
	}
	if err := cdev.Up(); err != nil {
		t.Fatal(err)
	}

	dial := func(network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return cnet.DialContext(ctx, network, address)
	}
	echo := func(network, address string, size int) error {
		c, err := dial(network, address)
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		msg := bytes.Repeat([]byte("w"), size)
		if _, err := c.Write(msg); err != nil {
			return err
		}
		got := make([]byte, size)
		if _, err := io.ReadFull(c, got); err != nil {
			return err
		}
		if !bytes.Equal(got, msg) {
			return errors.New("echo differs")
		}
		return nil
	}
	var err1 error
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if err1 = echo("tcp", lanAddr+":443", 64); err1 == nil {
			break
		}
	}
	if err1 != nil {
		t.Fatalf("TCP into the LAN: %v", err1)
	}
	if err := echo("udp", lanAddr+":7", 200); err != nil {
		t.Fatalf("UDP into the LAN: %v", err)
	}
	if err := echo("udp", lanAddr+":7", 3000); err != nil {
		t.Fatalf("a fragmented UDP datagram both ways: %v", err)
	}
	if err := echo("tcp", lanAddr+":443", 200000); err != nil {
		t.Fatalf("a large TCP transfer (MSS clamp): %v", err)
	}
	p, err := cnet.DialContext(context.Background(), "ping4", lanAddr)
	if err != nil {
		t.Fatal(err)
	}
	p.SetDeadline(time.Now().Add(5 * time.Second))
	req := []byte{8, 0, 0, 0, 0, 9, 0, 1, 'w', 'r', 'i', 't'}
	if _, err := p.Write(req); err != nil {
		t.Fatal(err)
	}
	if n, err := p.Read(make([]byte, 64)); err != nil || n < 8 {
		t.Fatalf("a ping into the LAN: %v", err)
	}
	p.Close()

	c, err := dial("udp", lanAddr+":9")
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("closed"))
	select {
	case <-seen.unreachable:
	case <-time.After(5 * time.Second):
		t.Fatal("the LAN's port unreachable did not come back through the gateway")
	}
	c.Close()

	if err := echo("tcp", lanAddr+":80", 8); err == nil {
		t.Fatal("a port the Allow does not name was forwarded")
	}
	if err := echo("tcp", lanSide+":443", 8); err == nil {
		t.Fatal("the gateway's own LAN address was reached")
	}
	if out, err := exec.Command("ip", "netns", "exec", "vma", "ping", "-c", "2", "-W", "1", "192.168.99.2").CombinedOutput(); err != nil {
		t.Fatalf("frames bridged on the host were cut by the isolation: %s", out)
	}
	if out, err := exec.Command("ip", "netns", "exec", "vma", "ping", "-c", "2", "-W", "1", "192.168.98.2").CombinedOutput(); err == nil {
		t.Fatalf("a host that did not forward routed between two bridges: %s", out)
	}
	if out, err := exec.Command("ip", "netns", "exec", "vma", "ping", "-c", "2", "-W", "1", "-I", "192.168.97.5", "192.168.88.10").CombinedOutput(); err == nil {
		t.Fatalf("a frame switched into a routed interface of the host kept its mark and was routed: %s", out)
	}
	if out, err := exec.Command("ip", "netns", "exec", "lan", "ping", "-c", "2", "-W", "1", "192.168.88.10").CombinedOutput(); err == nil {
		t.Fatalf("a host that did not forward routed between its other networks: %s", out)
	}
	out, _ := exec.Command("ip", "netns", "exec", "lan", "sh", "-c", "ip route add 100.64.0.0/10 via "+lanSide+"; timeout 3 nc -w 2 100.64.0.2 443 </dev/null; echo exit=$?").CombinedOutput()
	if !strings.Contains(string(out), "exit=1") {
		t.Fatalf("the LAN opened a flow to the client, or nc did not run: %s", out)
	}
}
