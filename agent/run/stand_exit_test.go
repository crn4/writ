//go:build stand && linux

package run

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/op"
)

const (
	internet  = "8.8.8.8"
	internet6 = "2001:4860::8888"
	decoy     = "9.9.9.9"
	decoy6    = "2001:db8:99::99"
	decoyDNS  = "1.1.1.1"
	cliWan    = "198.51.100.21"
	gwWan     = "198.51.100.22"
)

func exitHelper(args []string) int {
	switch args[0] {
	case "who":
		l, err := net.Listen("tcp", args[1])
		if err != nil {
			return 1
		}
		for {
			c, err := l.Accept()
			if err != nil {
				return 1
			}
			ap := netip.MustParseAddrPort(c.RemoteAddr().String())
			c.Write([]byte(ap.Addr().Unmap().String()))
			c.Close()
		}
	case "whoami", "whoamib":
		d := net.Dialer{Timeout: 3 * time.Second}
		target := args[1]
		if args[0] == "whoamib" {
			dev := args[1]
			target = args[2]
			d.Control = func(_, _ string, c syscall.RawConn) error {
				var err error
				c.Control(func(fd uintptr) {
					err = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
				})
				return err
			}
		}
		c, err := d.Dial("tcp", target)
		if err != nil {
			return 1
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		b, _ := io.ReadAll(c)
		fmt.Print(string(b))
		return 0
	case "sink":
		pc, err := net.ListenPacket("udp", args[1])
		if err != nil {
			return 1
		}
		buf := make([]byte, 64)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return 1
			}
			fmt.Println("got")
		}
	case "sendfrom":
		c, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(args[1]), 0)), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(args[2])))
		if err == nil {
			_, err = c.Write([]byte("x"))
		}
		if err != nil {
			return 1
		}
		return 0
	case "conv":
		c, err := net.DialUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort(args[1])), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(args[2])))
		if err != nil {
			return 1
		}
		c.Write([]byte("x"))
		buf := make([]byte, 64)
		for {
			if _, err := c.Read(buf); err != nil {
				return 1
			}
			fmt.Println("got")
		}
	case "send":
		c, err := net.DialTimeout("udp", args[1], time.Second)
		if err == nil {
			_, err = c.Write([]byte("x"))
		}
		if err != nil {
			return 1
		}
		return 0
	case "dnsfake":
		pc, err := net.ListenPacket("udp", args[1])
		if err != nil {
			return 1
		}
		a := netip.MustParseAddr(args[2]).As4()
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil || n < 12 {
				continue
			}
			r := append([]byte(nil), buf[:n]...)
			r[2] |= 0x80
			binary.BigEndian.PutUint16(r[6:], 1)
			r = append(r, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4)
			r = append(r, a[:]...)
			pc.WriteTo(r, from)
		}
	case "dnsask":
		c, err := net.DialTimeout("udp", args[1], time.Second)
		if err != nil {
			return 1
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		q := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
		if _, err := c.Write(q); err != nil {
			return 1
		}
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		if err != nil || n < 4 || buf[0] != 0x12 || buf[1] != 0x34 {
			return 1
		}
		fmt.Print(netip.AddrFrom4([4]byte(buf[n-4 : n])).String())
		return 0
	}
	return 2
}

func output(ns string, mode ...string) string {
	out, err := helper(ns, mode...).Output()
	if err != nil {
		return ""
	}
	return string(out)
}

type sinkLog struct {
	mu  sync.Mutex
	got int
}

func (s *sinkLog) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.got
}

func sink(t *testing.T, ns, addr string) *sinkLog {
	l := &sinkLog{}
	c := helper(ns, "sink", addr)
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	background(t, c)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			l.mu.Lock()
			l.got++
			l.mu.Unlock()
		}
	}()
	return l
}

func exitNet(t *testing.T) {
	netns(t, "hi")
	link(t, "hg", "inet0", "hi", "hi0")
	addr(t, "hg", "inet0", "203.0.113.1/24")
	addr(t, "hg", "inet0", "2001:db8:203::1/64")
	addr(t, "hi", "hi0", "203.0.113.2/24")
	addr(t, "hi", "hi0", "2001:db8:203::2/64")
	addr(t, "hi", "lo", internet+"/32")
	addr(t, "hi", "lo", internet6+"/128")
	run(t, inNS("hi", "ip", "route", "add", "default", "via", "203.0.113.1")...)
	run(t, inNS("hi", "ip", "-6", "route", "add", "default", "via", "2001:db8:203::1")...)
	run(t, inNS("hg", "ip", "route", "add", internet+"/32", "via", "203.0.113.2")...)
	run(t, inNS("hg", "ip", "-6", "route", "add", internet6+"/128", "via", "2001:db8:203::2")...)
	netns(t, "hk")
	run(t, inNS("hc", "ip", "link", "add", "dock0", "type", "bridge")...)
	run(t, inNS("hc", "ip", "link", "set", "dock0", "up")...)
	addr(t, "hc", "dock0", "172.18.0.1/24")
	addr(t, "hc", "dock0", "fd00:d0c::1/64")
	link(t, "hc", "vk", "hk", "eth1")
	run(t, inNS("hc", "ip", "link", "set", "vk", "master", "dock0")...)
	addr(t, "hk", "eth1", "172.18.0.2/24")
	run(t, inNS("hk", "ip", "route", "add", "default", "via", "172.18.0.1")...)
	run(t, inNS("hc", "sysctl", "-qw", "net.ipv4.ip_forward=1")...)
	run(t, inNS("hc", "nft", "add table ip dock; add chain ip dock post { type nat hook postrouting priority 100 ; } ; add rule ip dock post ip saddr 172.18.0.0/24 oifname != dock0 udp sport 40000 masquerade to :40000 ; add rule ip dock post ip saddr 172.18.0.0/24 oifname != dock0 masquerade")...)
	for _, a := range []string{decoy + "/32", decoyDNS + "/32", "100.64.0.1/32", internet + "/32"} {
		addr(t, "", "wan0", a)
	}
	addr(t, "", "wan0", decoy6+"/128")
}

func TestStandExit(t *testing.T) {
	sd := newStand(t, func(gw, cli *standNode) {
		cli.cfg.DNS.Enabled = true
		cli.cfg.Exit.Resolvers = []string{internet, "172.18.0.2"}
	})
	exitNet(t)
	cli, gw, bin := sd.cli, sd.gw, sd.bin
	sd.assert(op.Fact{Kind: op.FactRoute, Node: sd.gwRef, Prefixes: must(op.NewPrefixes(sd.pfx("0.0.0.0/0"), sd.pfx("::/0")))})
	sd.assert(op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "gw")},
		Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 1, High: 65535}, op.PortRange{Proto: op.ProtoUDP, Low: 53, High: 53},
			op.PortRange{Proto: 1}, op.PortRange{Proto: 58})),
		Prefixes: must(op.NewPrefixes(sd.pfx("0.0.0.0/0"), sd.pfx("::/0")))})
	background(t, helper("hi", "who", internet+":443"))
	background(t, helper("hi", "who", "["+internet6+"]:443"))
	far := helper("hi", "dnsfake", internet+":53", "203.0.113.99")
	background(t, far)
	for _, a := range []string{decoy + ":443", decoy + ":80", "[" + decoy6 + "]:443", internet + ":443"} {
		background(t, helper("", "who", a))
	}
	background(t, helper("", "dnsfake", decoyDNS+":53", "198.51.100.99"))
	gwSink := sink(t, "", "100.64.0.1:9")
	within(t, 60*time.Second, "both up with peers", func() bool { return cli.status().Peers == 1 && gw.status().Peers == 1 })

	conv := &sinkLog{}
	cc := helper("hk", "conv", "172.18.0.2:40000", "100.64.0.1:53")
	if out, err := cc.StdoutPipe(); err == nil {
		background(t, cc)
		go func() {
			sc := bufio.NewScanner(out)
			for sc.Scan() {
				conv.mu.Lock()
				conv.got++
				conv.mu.Unlock()
			}
		}()
	}
	within(t, 5*time.Second, "sanity: the container's flow to a peer is tracked", func() bool {
		out, _ := exec.Command("ip", "netns", "exec", "hc", "conntrack", "-L", "-p", "udp", "--dport", "53").CombinedOutput()
		return strings.Contains(string(out), "dst=100.64.0.1") && strings.Contains(string(out), "dport=40000")
	})
	run(t, "ip", "route", "add", "100.64.0.2/32", "via", cliWan)
	helper("", "sendfrom", "100.64.0.1", "100.64.0.2:40000").Run()
	time.Sleep(500 * time.Millisecond)
	if conv.count() != 0 {
		t.Fatal("the open network injected into a container's NATed flow to a peer")
	}
	for _, c := range [][2]string{{decoy + ":443", cliWan}, {internet + ":443", cliWan}, {"[" + decoy6 + "]:443", "2001:db8:ff::21"}} {
		if got := output("hc", "whoami", c[0]); got != c[1] {
			t.Fatalf("sanity: the open network does not see the client at %s before exit: %q", c[0], got)
		}
	}
	if got := output("hc", "dnsask", decoyDNS+":53"); got != "198.51.100.99" {
		t.Fatalf("sanity: the open network's resolver before exit: %q", got)
	}
	run(t, inNS("hc", "ip", "route", "add", "100.64.0.0/11", "via", standWan)...)
	helper("hc", "send", "100.64.0.1:9").Run()
	time.Sleep(500 * time.Millisecond)
	if gwSink.count() != 0 {
		t.Fatal("a DHCP 121 route for the network's range carried a packet to the open network")
	}
	if got := output("hc", "whoamib", "whc", decoy+":443"); got != cliWan {
		t.Fatalf("sanity: a socket bound to the WAN before exit: %q", got)
	}
	var ula [16]byte
	copy(ula[:], sd.c.G.Params.NetworkPrefix[:])
	ula[15] = 0x99
	peer6 := netip.AddrFrom16(ula).String()
	addr(t, "", "wan0", peer6+"/128")
	wild := sink(t, "hc", ":9998")
	run(t, "ip", "-6", "route", "add", "2001:db8:ff::21/128", "dev", "wan0")
	within(t, 10*time.Second, "sanity: the open network reaches a service on all addresses", func() bool {
		helper("", "sendfrom", standWan, cliWan+":9998").Run()
		return wild.count() > 0
	})
	time.Sleep(time.Second)
	for _, sp := range [][2]string{{"100.64.0.1", cliWan + ":9998"}, {peer6, "[2001:db8:ff::21]:9998"}} {
		got := wild.count()
		helper("", "sendfrom", sp[0], sp[1]).Run()
		time.Sleep(500 * time.Millisecond)
		if wild.count() != got {
			t.Errorf("the open network reached a service with a peer's source %s", sp[0])
		}
	}
	spoof := sink(t, "hc", "100.64.0.2:9999")
	helper("", "send", "100.64.0.2:9999").Run()
	time.Sleep(500 * time.Millisecond)
	if spoof.count() != 0 {
		t.Fatal("the open network reached the client's network address past the tunnel")
	}

	if err := cli.route(t, bin, "exit", gw.key()); err != nil {
		t.Fatal(err)
	}
	if err := cli.route(t, bin, "add", gw.key(), "10.5.0.0/16"); err == nil {
		t.Fatal("a client route beside exit was accepted")
	}
	within(t, 30*time.Second, "the internet through the exit", func() bool { return output("hc", "whoami", internet+":443") == "203.0.113.1" })
	for _, c := range []struct {
		what, got, want string
	}{
		{"IPv6 through the exit", output("hc", "whoami", "["+internet6+"]:443"), "2001:db8:203::1"},
		{"a public address the open network also serves", output("hc", "whoami", decoy+":443"), gwWan},
		{"DNS of other users goes through the exit", output("hc", "dnsask", decoyDNS+":53"), "203.0.113.99"},
		{"IPv6 to the open network", output("hc", "whoami", "["+decoy6+"]:443"), "2001:db8:ff::22"},
	} {
		if c.got != c.want {
			t.Errorf("%s: got %q, want %q", c.what, c.got, c.want)
		}
	}
	background(t, helper("hk", "dnsfake", "172.18.0.2:53", "172.18.0.99"))
	far.Process.Kill()
	within(t, 10*time.Second, "a resolver in a local bridge answers under exit", func() bool { return output("hc", "dnsask", decoyDNS+":53") == "172.18.0.99" })
	run(t, inNS("hc", "ip", "route", "add", decoy+"/32", "via", standWan)...)
	if got := output("hc", "whoami", decoy+":80"); got == cliWan {
		t.Error("a DHCP 121 route leaked a public address")
	}
	if got := output("hk", "whoami", internet+":443"); got != "203.0.113.1" {
		t.Errorf("a container behind NAT does not use the exit: %q", got)
	}
	if got := output("hk", "whoami", decoy+":443"); got != gwWan {
		t.Errorf("a container behind NAT reached the open network directly: %q", got)
	}
	if got := output("hc", "whoamib", "whc", decoy+":443"); got != "" {
		t.Errorf("a socket bound to the WAN left in the clear under exit: %q", got)
	}
	if st := cli.status(); len(st.Routes) == 0 || !strings.Contains(st.Routes[0].State, "in force") {
		t.Errorf("status under exit: %+v", st.Routes)
	}

	cli.cmd.Process.Signal(syscall.SIGTERM)
	cli.cmd.Wait()
	if got := output("hc", "whoami", decoy+":443"); got != "" {
		t.Errorf("a stopped agent under exit reached %s: %q", decoy, got)
	}
	cli.start(t, bin)
	within(t, 60*time.Second, "a restarted agent reaches the anchors and the exit again", func() bool { return output("hc", "whoami", internet+":443") == "203.0.113.1" })

	for i := range 4 {
		sd.c.Kill(i)
	}
	within(t, 60*time.Second, "the client stale without anchors", func() bool { return !cli.status().Fresh })
	for _, a := range []string{decoy + ":443", internet + ":443"} {
		if got := output("hc", "whoami", a); got != "" {
			t.Errorf("a stale node reached %s: %q", a, got)
		}
	}
	cli.cmd.Process.Kill()
	exec.Command("ip", "netns", "exec", "hc", "pkill", "-KILL", "-f", "writ-agent child").Run()
	within(t, 10*time.Second, "the tunnel gone", func() bool {
		return exec.Command("ip", "netns", "exec", "hc", "ip", "link", "show", "writ0").Run() != nil
	})
	for _, a := range []string{decoy + ":443", "[" + decoy6 + "]:443"} {
		if got := output("hc", "whoami", a); got == cliWan || got == "2001:db8:ff::21" {
			t.Errorf("a killed agent leaked %s: %q", a, got)
		}
	}
	if got := output("hc", "dnsask", decoyDNS+":53"); got == "198.51.100.99" {
		t.Error("a killed agent leaked DNS to the open network")
	}
	if got := output("hc", "whoamib", "whc", decoy+":443"); got != "" {
		t.Errorf("after the crash a socket bound to the WAN left in the clear: %q", got)
	}
	if got := output("hk", "whoami", decoy+":443"); got == cliWan {
		t.Error("after the crash a container leaked to the open network")
	}
	if err := cli.route(t, bin, "none"); err != nil {
		t.Fatal(err)
	}
	within(t, 10*time.Second, "route none without an agent opens the host again", func() bool { return output("hc", "whoami", decoy+":443") == cliWan })
	if got := output("hc", "whoamib", "whc", decoy+":443"); got != cliWan {
		t.Errorf("after route none a socket bound to the WAN is still blocked: %q", got)
	}
}
