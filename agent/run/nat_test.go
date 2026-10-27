//go:build nat && linux

package run

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/agent/control"
	"github.com/crn4/writ/agent/keys"
	"github.com/crn4/writ/anchor/anchortest"
	"github.com/crn4/writ/draft"
	"github.com/crn4/writ/op"
	"github.com/crn4/writ/params"
)

const (
	wanHost    = "198.51.100.1"
	listenPort = 51820
)

type nat int

const (
	fullCone nat = iota
	portRestricted
	symmetric
)

func (k nat) String() string { return [...]string{"full-cone", "port-restricted", "symmetric"}[k] }

func sh(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func in(ns string, args ...string) []string {
	return append([]string{"ip", "netns", "exec", ns}, args...)
}

type site struct {
	name string
	idx  int
	wan  string
	kind nat
}

func wan(t *testing.T) {
	sh(t, "ip", "link", "add", "wan0", "type", "bridge")
	t.Cleanup(func() { exec.Command("ip", "link", "del", "wan0").Run() })
	sh(t, "ip", "addr", "add", wanHost+"/24", "dev", "wan0")
	sh(t, "ip", "link", "set", "wan0", "up")
	exec.Command("sysctl", "-qw", "net.bridge.bridge-nf-call-iptables=0").Run()
}

func newSite(t *testing.T, name string, idx int, kind nat) *site {
	t.Helper()
	s := &site{name: name, idx: idx, wan: fmt.Sprintf("198.51.100.%d", 10+idx), kind: kind}
	r, h := "r"+name, "h"+name
	lan := fmt.Sprintf("10.%d.0.", idx)
	sh(t, "ip", "netns", "add", r)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", r).Run() })
	sh(t, "ip", "netns", "add", h)
	t.Cleanup(func() { exec.Command("ip", "netns", "del", h).Run() })
	sh(t, "ip", "link", "add", "w"+name, "type", "veth", "peer", "name", "x"+name)
	sh(t, "ip", "link", "set", "x"+name, "netns", r)
	sh(t, "ip", "link", "set", "w"+name, "master", "wan0", "up")
	sh(t, "ip", "link", "add", "l"+name, "type", "veth", "peer", "name", "y"+name)
	sh(t, "ip", "link", "set", "l"+name, "netns", r)
	sh(t, "ip", "link", "set", "y"+name, "netns", h)
	sh(t, in(r, "ip", "addr", "add", s.wan+"/24", "dev", "x"+name)...)
	sh(t, in(r, "ip", "addr", "add", lan+"1/24", "dev", "l"+name)...)
	sh(t, in(h, "ip", "addr", "add", lan+"2/24", "dev", "y"+name)...)
	for _, l := range [][2]string{{r, "lo"}, {r, "x" + name}, {r, "l" + name}, {h, "lo"}, {h, "y" + name}} {
		sh(t, in(l[0], "ip", "link", "set", l[1], "up")...)
	}
	sh(t, in(h, "ip", "route", "add", "default", "via", lan+"1")...)
	sh(t, in(r, "sysctl", "-qw", "net.ipv4.ip_forward=1")...)
	masq := in(r, "iptables", "-t", "nat", "-A", "POSTROUTING", "-o", "x"+name, "-j", "MASQUERADE")
	if kind == symmetric {
		masq = append(masq, "--random-fully")
	}
	sh(t, masq...)
	if kind == fullCone {
		sh(t, in(r, "iptables", "-t", "nat", "-A", "PREROUTING", "-i", "x"+name, "-p", "udp", "--dport", strconv.Itoa(listenPort),
			"-j", "DNAT", "--to-destination", lan+"2:"+strconv.Itoa(listenPort))...)
	}
	return s
}

func (s *site) renumber(t *testing.T) {
	r := "r" + s.name
	sh(t, in(r, "ip", "addr", "del", s.wan+"/24", "dev", "x"+s.name)...)
	s.wan = fmt.Sprintf("198.51.100.%d", 100+s.idx)
	sh(t, in(r, "ip", "addr", "add", s.wan+"/24", "dev", "x"+s.name)...)
}

type child struct {
	cmd  *exec.Cmd
	mu   sync.Mutex
	last time.Time
}

func (c *child) reachedAfter(t time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last.After(t)
}

func spawn(t *testing.T, n *node, ns, dial string) *child {
	t.Helper()
	if err := os.MkdirAll(n.cfg.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keys.Save(n.cfg.Keys(), n.keys); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(n.cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &child{cmd: exec.Command("ip", "netns", "exec", ns, os.Args[0], "-test.run", "^$")}
	c.cmd.Env = append(os.Environ(), childEnv+"="+path, dialEnv+"="+dial)
	c.cmd.Stderr = os.Stderr
	out, err := c.cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c.cmd.Process.Kill()
		c.cmd.Wait()
	})
	go func() {
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			if v, ok := strings.CutPrefix(sc.Text(), "ok "); ok {
				if ns, err := strconv.ParseInt(v, 10, 64); err == nil {
					c.mu.Lock()
					c.last = time.Unix(0, ns)
					c.mu.Unlock()
				}
			}
		}
	}()
	return c
}

func natNode(t *testing.T, c *anchortest.Cluster, gen string) *node {
	n := newNode(t, c, gen)
	n.cfg.Anchors = n.cfg.Anchors[:0]
	for i := range 4 {
		n.cfg.Anchors = append(n.cfg.Anchors, config.Anchor{RPC: c.RPC(i), Fresh: "http" + strings.TrimPrefix(c.TN.Fresh(i), "tcp"),
			Reflect: strings.TrimPrefix(c.TN.Reflect(i), "udp://")})
	}
	n.cfg.Tunnel.ListenPort = listenPort
	n.cfg.Endpoints.Discover, n.cfg.Endpoints.Loopback, n.cfg.Endpoints.Timeout = true, false, config.Duration(time.Second)
	return n
}

func status(t *testing.T, n *node) control.Status {
	s, err := control.GetStatus(n.cfg.Control.Socket, time.Second)
	if err != nil {
		return control.Status{}
	}
	return s
}

func TestNAT(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root for network namespaces")
	}
	wan(t)
	c := anchortest.NewOn(t, anchorBin, 4, wanHost)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 16, DeviceLimit: 16,
		FactLimit: 40, Term: c.Time + 30*params.Day, Guards: must(op.NewSubjects())}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	allow, _ := ad.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	submit(c, allow.Append(nil))
	gen := writeGenesis(t, &c.G)

	enroll := func(n *node, name, tag string) {
		d := ad.draftEnroll(n, name, tag)
		b, err := control.Sign(n.cfg.Control.Socket, d.Append(nil), signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, b)
	}
	for i, tc := range []struct {
		cli, srv nat
		direct   bool
	}{
		{fullCone, fullCone, true},
		{portRestricted, portRestricted, false},
		{symmetric, fullCone, true},
		{portRestricted, symmetric, false},
		{symmetric, symmetric, false},
	} {
		t.Run(tc.cli.String()+"-"+tc.srv.String(), func(t *testing.T) {
			a, b := newSite(t, fmt.Sprintf("a%d", i), 2*i+1, tc.cli), newSite(t, fmt.Sprintf("b%d", i), 2*i+2, tc.srv)
			cli, srv := natNode(t, c, gen), natNode(t, c, gen)
			spawn(t, srv, "h"+b.name, "")
			cliChild := spawn(t, cli, "h"+a.name, srv.addr.String())
			within(t, 60*time.Second, "fresh", func() bool { return status(t, cli).Fresh && status(t, srv).Fresh })
			enroll(srv, fmt.Sprintf("srv%d", i), "srv")
			enroll(cli, fmt.Sprintf("cli%d", i), "cli")
			start := time.Now()
			if !tc.direct {
				within(t, 30*time.Second, "mapping classified", func() bool {
					return status(t, cli).Symmetric == (tc.cli == symmetric) && status(t, srv).Symmetric == (tc.srv == symmetric)
				})
				time.Sleep(20 * time.Second)
				if cliChild.reachedAfter(start) {
					t.Fatal("reached directly through symmetric NAT")
				}
				return
			}
			t.Cleanup(func() {
				if t.Failed() {
					for _, r := range []string{"r" + a.name, "r" + b.name} {
						out, _ := exec.Command("ip", "netns", "exec", r, "conntrack", "-L", "-p", "udp").CombinedOutput()
						t.Logf("%s conntrack:\n%s", r, out)
					}
					t.Logf("client %+v\nserver %+v", status(t, cli), status(t, srv))
				}
			})
			within(t, 60*time.Second, "direct flow", func() bool { return cliChild.reachedAfter(start) })
			if s := status(t, cli); s.Symmetric != (tc.cli == symmetric) {
				t.Fatalf("client status %+v", s)
			}
			if tc.cli != fullCone {
				return
			}
			a.renumber(t)
			moved := time.Now()
			within(t, 60*time.Second, "flow after the client's public address changed", func() bool {
				return cliChild.reachedAfter(moved.Add(3 * time.Second))
			})
		})
	}
}

func (ad *admin) draftEnroll(n *node, name, tag string) *draft.Draft {
	d, _ := ad.draft(op.KindEnroll, func(b *op.Body) {
		b.Enroll = op.Enroll{Node: n.keys.NodePublic(), WireGuard: n.keys.WireGuardPublic(), Owner: op.Owner{Area: path("t1")}, Name: []byte(name),
			Tags: must(op.NewPaths(path("t1", tag)))}
	})
	return d
}
