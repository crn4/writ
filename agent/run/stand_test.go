//go:build stand && linux

package run

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/agent/routes"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

const (
	standEnv  = "WRIT_STAND"
	standWan  = "198.51.100.1"
	standUser = "writ"
	lanHost   = "10.200.0.2"
	lanGW     = "10.200.0.1"
	lanOther  = "10.201.0.2"
	lanHost6  = "2001:db8:200::2"
)

func init() {
	if mode := os.Getenv(standEnv); mode != "" {
		os.Exit(standHelper(strings.Fields(mode)))
	}
}

func standHelper(args []string) int {
	switch args[0] {
	case "serve":
		return serveEcho(args[1], args[2])
	case "dial":
		size, _ := strconv.Atoi(args[3])
		if dialEcho(args[1], args[2], size) != nil {
			return 1
		}
		return 0
	case "hold":
		return hold(args[1])
	case "hello":
		return hello(args[1])
	}
	return exitHelper(args)
}

func serveEcho(proto, addr string) int {
	if proto == "udp" {
		c, err := net.ListenPacket("udp", addr)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		buf := make([]byte, 65536)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return 1
			}
			c.WriteTo(buf[:n], from)
		}
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for {
		c, err := l.Accept()
		if err != nil {
			return 1
		}
		go func() {
			defer c.Close()
			io.Copy(c, c)
		}()
	}
}

func dialEcho(proto, addr string, size int) error {
	c, err := net.DialTimeout(proto, addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	msg := bytes.Repeat([]byte{'w'}, size)
	if _, err := c.Write(msg); err != nil {
		return err
	}
	got := make([]byte, size)
	_, err = io.ReadFull(c, got)
	return err
}

func hold(addr string) int {
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		fmt.Println("fail")
		return 1
	}
	b := []byte{1}
	for {
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write(b); err != nil {
			fmt.Println("fail")
			return 1
		}
		if _, err := io.ReadFull(c, b); err != nil {
			fmt.Println("fail")
			return 1
		}
		fmt.Println("ok")
		time.Sleep(200 * time.Millisecond)
	}
}

func run(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func helper(ns string, mode ...string) *exec.Cmd {
	c := exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run", "^$")
	if ns == "" {
		c = exec.Command(os.Args[0], "-test.run", "^$")
	}
	c.Env = append(os.Environ(), standEnv+"="+strings.Join(mode, " "))
	return c
}

func background(t *testing.T, c *exec.Cmd) {
	t.Helper()
	c.Stderr = os.Stderr
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.Process.Kill()
		c.Wait()
	})
}

func leaks() bool {
	return reaches("hc", "tcp", lanHost+":8443", 16) || reaches("hc", "tcp", "["+lanHost6+"]:8443", 16)
}

func leaksBoth() bool {
	return reaches("hc", "tcp", lanHost+":8443", 16) && reaches("hc", "tcp", "["+lanHost6+"]:8443", 16)
}

func reaches(ns, proto, addr string, size int) bool {
	return helper(ns, "dial", proto, addr, strconv.Itoa(size)).Run() == nil
}

func netns(t *testing.T, name string) {
	run(t, "ip", "netns", "add", name)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", name).Run() })
	run(t, "ip", "netns", "exec", name, "ip", "link", "set", "lo", "up")
	run(t, "ip", "netns", "exec", name, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0")
}

func link(t *testing.T, a, aName, b, bName string) {
	run(t, "ip", "link", "add", aName, "type", "veth", "peer", "name", bName)
	run(t, "ip", "link", "set", aName, "netns", a)
	run(t, "ip", "link", "set", bName, "netns", b)
	for _, l := range [][2]string{{a, aName}, {b, bName}} {
		run(t, inNS(l[0], "ip", "link", "set", l[1], "up")...)
	}
}

func inNS(ns string, args ...string) []string {
	if ns == "" {
		return args
	}
	return append([]string{"ip", "netns", "exec", ns}, args...)
}

func addr(t *testing.T, ns, dev, a string) {
	args := []string{"ip", "addr", "add", a, "dev", dev}
	if strings.Contains(a, ":") {
		args = append(args, "nodad")
	}
	run(t, inNS(ns, args...)...)
}

func standNet(t *testing.T) {
	run(t, "ip", "link", "add", "wan0", "type", "bridge")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "wan0").Run() })
	run(t, "ip", "addr", "add", standWan+"/24", "dev", "wan0")
	run(t, "ip", "link", "set", "wan0", "up")
	run(t, "ip", "addr", "add", lanHost+"/32", "dev", "wan0")
	run(t, "sysctl", "-qw", "net.ipv6.conf.all.disable_ipv6=0")
	addr(t, "", "wan0", "2001:db8:ff::1/64")
	addr(t, "", "wan0", lanHost6+"/128")
	exec.Command("sysctl", "-qw", "net.bridge.bridge-nf-call-iptables=0").Run()
	for _, n := range []struct{ ns, wan string }{{"hc", "198.51.100.21"}, {"hg", "198.51.100.22"}} {
		netns(t, n.ns)
		run(t, "ip", "link", "add", "w"+n.ns, "type", "veth", "peer", "name", "b"+n.ns)
		bridgeEnd := "b" + n.ns
		t.Cleanup(func() { exec.Command("ip", "link", "del", bridgeEnd).Run() })
		run(t, "ip", "link", "set", "w"+n.ns, "netns", n.ns)
		run(t, inNS(n.ns, "ip", "link", "set", "w"+n.ns, "up")...)
		run(t, "ip", "link", "set", "b"+n.ns, "master", "wan0", "up")
		addr(t, n.ns, "w"+n.ns, n.wan+"/24")
		addr(t, n.ns, "w"+n.ns, "2001:db8:ff::"+n.wan[strings.LastIndex(n.wan, ".")+1:]+"/64")
		run(t, inNS(n.ns, "ip", "route", "add", "default", "via", standWan)...)
		run(t, inNS(n.ns, "ip", "-6", "route", "add", "default", "via", "2001:db8:ff::1")...)
	}
	netns(t, "hl")
	netns(t, "hm")
	link(t, "hg", "lan0", "hl", "hl0")
	link(t, "hg", "lan1", "hm", "hm0")
	addr(t, "hg", "lan0", lanGW+"/24")
	addr(t, "hg", "lan0", "2001:db8:200::1/64")
	addr(t, "hg", "lan1", "10.201.0.1/24")
	addr(t, "hl", "hl0", lanHost+"/24")
	addr(t, "hl", "hl0", lanHost6+"/64")
	addr(t, "hm", "hm0", lanOther+"/24")
	run(t, inNS("hl", "ip", "route", "add", "default", "via", lanGW)...)
	run(t, inNS("hl", "ip", "-6", "route", "add", "default", "via", "2001:db8:200::1")...)
	run(t, inNS("hm", "ip", "route", "add", "default", "via", "10.201.0.1")...)
}

type standNode struct {
	*node
	ns      string
	name    string
	wan     string
	path    string
	cmd     *exec.Cmd
	running bool
	lines   []string
	mu      sync.Mutex
}

func chown(t *testing.T, path string, uid int) {
	if err := os.Chown(path, uid, -1); err != nil {
		t.Fatal(err)
	}
}

func newStandNode(t *testing.T, c *anchortest.Cluster, gen, ns, name, wan string, uid int) *standNode {
	n := newNode(t, c, gen)
	n.cfg.User = standUser
	n.cfg.DNS.Enabled = false
	n.cfg.Tunnel.Interface = "writ0"
	n.cfg.Endpoints.Discover, n.cfg.Endpoints.Loopback = false, false
	n.cfg.Endpoints.Advertise = []string{fmt.Sprintf("%s:%d", wan, n.cfg.Tunnel.ListenPort)}
	n.cfg.Anchors = n.cfg.Anchors[:0]
	for i := range c.TN.Anchors {
		n.cfg.Anchors = append(n.cfg.Anchors, config.Anchor{URL: c.URL(i)})
	}
	etc := filepath.Join(t.TempDir(), "etc")
	if err := os.Mkdir(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Dir(etc), filepath.Dir(filepath.Dir(etc)), filepath.Dir(n.cfg.Dir)} {
		os.Chmod(d, 0o755)
	}
	n.cfg.Routes.File = filepath.Join(etc, "routes.json")
	n.cfg.Routes.Pid, n.cfg.Routes.Lock, n.cfg.Routes.State = "/run/writ-"+name+".pid", "/run/writ-"+name+".lock", "/run/writ-"+name+".routes"
	n.cfg.Gateway.State = "/run/writ-" + name + ".forwarding"
	if err := n.cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(n.cfg.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(n.cfg.Keys(), n.keys); err != nil {
		t.Fatal(err)
	}
	chown(t, n.cfg.Dir, uid)
	chown(t, n.cfg.Keys(), uid)
	chown(t, filepath.Dir(n.cfg.Control.Socket), uid)
	s := &standNode{node: n, ns: ns, name: name, wan: wan, path: filepath.Join(etc, "agent.json")}
	s.write(t)
	return s
}

func (s *standNode) write(t *testing.T) {
	b, err := json.Marshal(s.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (s *standNode) start(t *testing.T, bin string) {
	s.cmd = exec.Command("ip", "netns", "exec", s.ns, bin, "run", "-config", s.path)
	pr, pw := io.Pipe()
	s.cmd.Stdout, s.cmd.Stderr = pw, pw
	go func() {
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			t.Logf("%s: %s", s.name, sc.Text())
			s.mu.Lock()
			s.lines = append(s.lines, sc.Text())
			s.mu.Unlock()
		}
	}()
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.running = true
	s.mu.Unlock()
	cmd := s.cmd
	t.Cleanup(func() {
		cmd.Process.Signal(syscall.SIGTERM)
		cmd.Wait()
		pw.Close()
	})
}

func (s *standNode) status() control.Status {
	st, err := control.GetStatus(s.cfg.Control.Socket, time.Second)
	if err != nil {
		return control.Status{}
	}
	return st
}

func (s *standNode) key() string {
	id := s.keys.NodePublic().ID()
	return hex.EncodeToString(id[:])
}

func (s *standNode) route(t *testing.T, bin string, args ...string) error {
	out, err := exec.Command("ip", append([]string{"netns", "exec", s.ns, bin, "route"}, append(args, "-config", s.path)...)...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, out)
	}
	return nil
}

func routeGet(ns, dst string) string {
	out, _ := exec.Command("ip", "netns", "exec", ns, "ip", "route", "get", dst).CombinedOutput()
	return string(out)
}

type held struct {
	mu   sync.Mutex
	last time.Time
	dead bool
}

func holdFlow(t *testing.T, ns, addr string) *held {
	h := &held{}
	c := helper(ns, "hold", addr)
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	background(t, c)
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			h.mu.Lock()
			if sc.Text() == "ok" {
				h.last = time.Now()
			} else {
				h.dead = true
			}
			h.mu.Unlock()
		}
		h.mu.Lock()
		h.dead = true
		h.mu.Unlock()
	}()
	return h
}

func (h *held) alive() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.dead && time.Since(h.last) < time.Second
}

func (h *held) gone() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dead || time.Since(h.last) > 3*time.Second
}

type stand struct {
	t       *testing.T
	c       *anchortest.Cluster
	ad      *admin
	bin     string
	gw, cli *standNode
	gwRef   op.FactRef
	gen     string
}

func (s *stand) assert(f op.Fact) op.FactRef {
	d, ref := s.ad.draft(op.KindAssert, func(b *op.Body) { b.Assert = op.Assert{Fact: f} })
	submit(s.c, d.Append(nil))
	return ref
}

func (s *stand) retract(refs ...op.FactRef) {
	d, _ := s.ad.draft(op.KindRetract, func(b *op.Body) { b.Retract = op.Retract{Facts: must(op.NewFactRefs(refs...))} })
	submit(s.c, d.Append(nil))
}

func (s *stand) pfx(p string) op.Prefix {
	o, err := routes.ParsePrefix(p)
	if err != nil {
		s.t.Fatal(err)
	}
	return o
}

func standAnchors(t *testing.T) int {
	s := os.Getenv("STAND_ANCHORS")
	if s == "" {
		return 4
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		t.Fatalf("STAND_ANCHORS=%q", s)
	}
	return n
}

func newStand(t *testing.T, prepare func(gw, cli *standNode)) *stand {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	bin := os.Getenv("WRIT_AGENT_BIN")
	if bin == "" {
		t.Skip("WRIT_AGENT_BIN names the writ-agent binary")
	}
	u, err := user.Lookup(standUser)
	if err != nil {
		t.Skipf("needs a user %s: %v", standUser, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	standNet(t)
	c := anchortest.NewOn(t, anchorBin, standAnchors(t), standWan)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps:      must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area}, op.Cap{Action: op.ActRoute, Area: area}, op.Cap{Action: op.ActPool, Area: area})),
		NodeLimit: 16, DeviceLimit: 16, FactLimit: 40, Term: c.Time + 30*params.Day, Guards: must(op.NewSubjects())}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	gen := writeGenesis(t, &c.G)
	os.Chmod(filepath.Dir(gen), 0o755)
	os.Chmod(gen, 0o644)

	gw := newStandNode(t, c, gen, "hg", "gw", "198.51.100.22", uid)
	gw.cfg.Gateway.Enabled = true
	cli := newStandNode(t, c, gen, "hc", "cli", "198.51.100.21", uid)
	prepare(gw, cli)
	gw.write(t)
	cli.write(t)
	gw.start(t, bin)
	cli.start(t, bin)
	within(t, 90*time.Second, "fresh", func() bool { return cli.status().Fresh && gw.status().Fresh })

	enroll := func(n *standNode, tag string, v4 byte) op.FactRef {
		d, ref := ad.draft(op.KindEnroll, func(b *op.Body) {
			b.Enroll = op.Enroll{Node: n.keys.NodePublic(), WireGuard: n.keys.WireGuardPublic(), Owner: op.Owner{Area: path("t1")}, Name: []byte(n.name),
				Tags: must(op.NewPaths(path("t1", tag))), HasIPv4: true, IPv4: [4]byte{100, 64, 0, v4}}
		})
		b, err := control.Sign(n.cfg.Control.Socket, d.Append(nil), signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, b)
		return ref
	}
	gwRef := enroll(gw, "gw", 1)
	enroll(cli, "cli", 2)
	return &stand{t: t, c: c, ad: ad, bin: bin, gw: gw, cli: cli, gwRef: gwRef, gen: gen}
}

func TestStandClientGatewayLAN(t *testing.T) {
	sd := newStand(t, func(*standNode, *standNode) {})
	c, bin, gw, cli, gwRef, assert, retract, pfx := sd.c, sd.bin, sd.gw, sd.cli, sd.gwRef, sd.assert, sd.retract, sd.pfx
	route := assert(op.Fact{Kind: op.FactRoute, Node: gwRef, Prefixes: must(op.NewPrefixes(pfx("10.200.0.0/24"), pfx("2001:db8:200::/64")))})
	allowFact := op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "gw")},
		Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 443, High: 443}, op.PortRange{Proto: op.ProtoUDP, Low: 53, High: 53},
			op.PortRange{Proto: 1}, op.PortRange{Proto: 58})),
		Prefixes: must(op.NewPrefixes(pfx("10.0.0.0/8"), pfx("2001:db8::/32")))}
	allow := assert(allowFact)

	for _, s := range [][3]string{{"hl", "tcp", lanHost + ":443"}, {"hl", "udp", lanHost + ":53"}, {"hl", "tcp", "[" + lanHost6 + "]:443"},
		{"hm", "tcp", lanOther + ":443"}, {"hg", "tcp", lanGW + ":443"}} {
		background(t, helper(s[0], "serve", s[1], s[2]))
	}
	background(t, helper("", "serve", "tcp", lanHost+":8443"))
	background(t, helper("", "serve", "tcp", "["+lanHost6+"]:8443"))
	within(t, 60*time.Second, "both up with peers", func() bool { return cli.status().Peers == 1 && gw.status().Peers == 1 })

	within(t, 10*time.Second, "the open network serves both prefixes before they are chosen", leaksBoth)
	for _, p := range []string{"10.200.0.0/24", "2001:db8:200::/64", "10.201.0.0/24"} {
		if err := cli.route(t, bin, "add", gw.key(), p); err != nil {
			t.Fatal(err)
		}
	}
	if err := cli.route(t, bin, "add", gw.key(), "10.200.0.0/16"); err == nil {
		t.Fatal("an overlapping choice was accepted")
	}
	within(t, 30*time.Second, "TCP into the LAN", func() bool { return reaches("hc", "tcp", lanHost+":443", 16) })
	if leaks() {
		t.Fatal("a chosen prefix still reaches the open network")
	}
	for _, c := range []struct {
		what  string
		ok    bool
		check func() bool
	}{
		{"UDP into the LAN", true, func() bool { return reaches("hc", "udp", lanHost+":53", 64) }},
		{"a fragmented UDP datagram", true, func() bool { return reaches("hc", "udp", lanHost+":53", 3000) }},
		{"200 KB over TCP", true, func() bool { return reaches("hc", "tcp", lanHost+":443", 200000) }},
		{"IPv6 into the LAN", true, func() bool { return reaches("hc", "tcp", "["+lanHost6+"]:443", 16) }},
		{"ping into the LAN", true, func() bool {
			return exec.Command("ip", "netns", "exec", "hc", "ping", "-c1", "-W2", lanHost).Run() == nil
		}},
		{"a port the Allow does not name", false, func() bool { return reaches("hc", "tcp", lanHost+":80", 16) }},
		{"the gateway's own LAN address", false, func() bool { return reaches("hc", "tcp", lanGW+":443", 16) }},
		{"a chosen prefix without a Route in force", false, func() bool { return reaches("hc", "tcp", lanOther+":443", 16) }},
	} {
		if c.check() != c.ok {
			t.Errorf("%s: got %v", c.what, !c.ok)
		}
	}
	st := cli.status()
	t.Logf("client routes: %+v", st.Routes)
	if len(st.Routes) != 3 {
		t.Fatalf("status routes %+v", st.Routes)
	}
	for _, r := range st.Routes {
		want := "in force"
		if r.Prefix == "10.201.0.0/24" {
			want = "no Route in force"
		}
		if r.State != want {
			t.Errorf("status of %s: %s, want %s", r.Prefix, r.State, want)
		}
	}
	cv4 := "100.64.0.2"
	background(t, helper("hc", "serve", "tcp", cv4+":443"))
	if reaches("hl", "tcp", cv4+":443", 16) {
		t.Error("the LAN opened a flow to the client")
	}

	settle := func() {
		h := int64(c.Height(0)) + 2
		c.WaitHeight(0, h)
		within(t, 30*time.Second, "both agents at the chain's height", func() bool {
			return int64(cli.status().Height) >= h && int64(gw.status().Height) >= h
		})
	}
	wide := assert(op.Fact{Kind: op.FactRoute, Node: gwRef, Prefixes: must(op.NewPrefixes(pfx("0.0.0.0/0"), pfx("::/0")))})
	settle()
	retract(route)
	settle()
	for i := range 5 {
		if reaches("hc", "tcp", lanHost+":443", 16) {
			t.Fatalf("a default Route opened a connected subnet (try %d)", i)
		}
		time.Sleep(time.Second)
	}
	if st := cli.status(); len(st.Routes) == 0 || st.Routes[0].State != "in force" {
		t.Fatalf("the choice through a default Route is not in force: %+v", st.Routes)
	}
	narrow := assert(op.Fact{Kind: op.FactRoute, Node: gwRef, Prefixes: must(op.NewPrefixes(pfx("10.200.0.0/24")))})
	within(t, 30*time.Second, "a Route inside the connected subnet opens it", func() bool { return reaches("hc", "tcp", lanHost+":443", 16) })
	if reaches("hc", "tcp", lanOther+":443", 16) {
		t.Error("the other connected subnet opened through the default Route")
	}

	flow := holdFlow(t, "hc", lanHost+":443")
	within(t, 10*time.Second, "a held flow", flow.alive)
	retract(allow)
	within(t, 30*time.Second, "revoking the Allow cuts the flow", flow.gone)
	allow = assert(allowFact)
	within(t, 30*time.Second, "the Allow back", func() bool { return reaches("hc", "tcp", lanHost+":443", 16) })
	_ = wide
	_ = narrow

	flow = holdFlow(t, "hc", lanHost+":443")
	within(t, 10*time.Second, "a held flow", flow.alive)
	if err := cli.route(t, bin, "del", gw.key(), "10.200.0.0/24"); err != nil {
		t.Fatal(err)
	}
	within(t, 10*time.Second, "route del cuts the flow", flow.gone)
	if reaches("hc", "tcp", lanHost+":443", 16) {
		t.Fatal("reached after route del")
	}
	within(t, 10*time.Second, "after route del the prefix follows the open network", leaks)
	if got := routeGet("hc", lanHost); !strings.Contains(got, "via "+standWan) {
		t.Fatalf("after route del the prefix should follow the main table: %s", got)
	}
	if err := cli.route(t, bin, "add", gw.key(), "10.200.0.0/24"); err != nil {
		t.Fatal(err)
	}
	within(t, 30*time.Second, "route add again", func() bool { return reaches("hc", "tcp", lanHost+":443", 16) })

	if err := cli.route(t, bin, "add", gw.key(), "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	settle()
	if st := cli.status(); !st.Fresh || !st.Up || !reaches("hc", "tcp", lanHost+":443", 16) {
		t.Fatalf("anchors and the gateway's endpoint inside a chosen prefix broke the agent: %+v", st)
	}
	cli.cmd.Process.Signal(syscall.SIGTERM)
	cli.cmd.Wait()
	cli.start(t, bin)
	within(t, 60*time.Second, "a restarted agent with the anchors inside a chosen prefix", func() bool {
		st := cli.status()
		return st.Fresh && st.Up && reaches("hc", "tcp", lanHost+":443", 16)
	})
	if err := cli.route(t, bin, "del", gw.key(), "198.51.100.0/24"); err != nil {
		t.Fatal(err)
	}
	if got := routeGet("hc", lanHost); !strings.Contains(got, "dev writ0") {
		t.Fatalf("before the crash: %s", got)
	}
	cli.cmd.Process.Kill()
	exec.Command("ip", "netns", "exec", "hc", "pkill", "-KILL", "-f", "writ-agent child").Run()
	within(t, 10*time.Second, "the tunnel gone", func() bool {
		return exec.Command("ip", "netns", "exec", "hc", "ip", "link", "show", "writ0").Run() != nil
	})
	if got := routeGet("hc", lanHost); !strings.Contains(got, "unreachable") {
		t.Fatalf("a crashed agent leaked a chosen prefix: %s", got)
	}
	if leaks() {
		t.Fatal("a crashed agent let a chosen prefix reach the open network")
	}
	if got := routeGet("hc", "198.51.100.9"); strings.Contains(got, "unreachable") {
		t.Fatalf("an unchosen destination was blocked: %s", got)
	}
	if err := cli.route(t, bin, "del", gw.key(), "10.200.0.0/24"); err != nil {
		t.Fatal(err)
	}
	if got := routeGet("hc", lanHost); strings.Contains(got, "unreachable") {
		t.Fatalf("route del without an agent left the prefix blocked: %s", got)
	}
	if err := cli.route(t, bin, "del", gw.key(), "2001:db8:200::/64"); err != nil {
		t.Fatal(err)
	}
	within(t, 10*time.Second, "route del without an agent opens both prefixes again", leaksBoth)
}
