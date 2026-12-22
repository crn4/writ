//go:build nat && linux

package run

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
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
	"github.com/crn4/writ/anchor"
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

func newSite(t *testing.T, name string, idx int, kind nat, open bool) *site {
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
	if !open {
		sh(t, in(r, "iptables", "-A", "INPUT", "-i", "x"+name, "-p", "udp", "-j", "DROP")...)
	}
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

type sample struct {
	at      time.Time
	relayed bool
}

type move struct {
	at   time.Time
	addr string
	peer string
	last time.Time
}

type child struct {
	cmd     *exec.Cmd
	mu      sync.Mutex
	samples []sample
	moves   []move
}

func (c *child) movesAfter(t time.Time, peer *node) []move {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := peer.keys.WireGuardPublic()
	var out []move
	for _, m := range c.moves {
		if m.at.After(t) && m.peer == hex.EncodeToString(key[:]) {
			out = append(out, m)
		}
	}
	return out
}

func (c *child) reachedAfter(t time.Time) bool {
	s, ok := c.latest()
	return ok && s.at.After(t)
}

func (c *child) latest() (sample, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.samples) == 0 {
		return sample{}, false
	}
	return c.samples[len(c.samples)-1], true
}

func (c *child) between(from, to time.Time) []sample {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []sample
	for _, s := range c.samples {
		if !s.at.Before(from) && !s.at.After(to) {
			out = append(out, s)
		}
	}
	return out
}

func (c *child) timeline(from time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var b strings.Builder
	for i, s := range c.samples {
		if i == 0 || s.relayed != c.samples[i-1].relayed || s.at.Sub(c.samples[i-1].at) > 2*time.Second {
			fmt.Fprintf(&b, " %.1fs:%s", s.at.Sub(from).Seconds(), map[bool]string{true: "relay", false: "direct"}[s.relayed])
		}
	}
	if n := len(c.samples); n > 0 {
		fmt.Fprintf(&b, " last %.1fs, %d samples", c.samples[n-1].at.Sub(from).Seconds(), n)
	}
	return b.String()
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
	c.cmd.Env = append(os.Environ(), childEnv+"="+path, dialEnv+"="+dial, endsEnv+"=1")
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
			f := strings.Fields(sc.Text())
			if !(len(f) == 3 && f[0] == "ok" || len(f) == 5 && f[0] == "ep") {
				continue
			}
			if ns, err := strconv.ParseInt(f[1], 10, 64); err == nil {
				c.mu.Lock()
				if f[0] == "ok" {
					c.samples = append(c.samples, sample{at: time.Unix(0, ns), relayed: f[2] == "1"})
				} else {
					m := move{at: time.Unix(0, ns), addr: f[2], peer: f[3]}
					if last, err := strconv.ParseInt(f[4], 10, 64); err == nil && last > 0 {
						m.last = time.Unix(0, last)
					}
					c.moves = append(c.moves, m)
				}
				c.mu.Unlock()
			}
		}
	}()
	return c
}

func natNode(t *testing.T, c *anchortest.Cluster, gen string, via netip.AddrPort) *node {
	n := newNode(t, c, gen)
	n.cfg.Anchors = n.cfg.Anchors[:0]
	for i := range 4 {
		n.cfg.Anchors = append(n.cfg.Anchors, config.Anchor{URL: c.URL(i),
			Reflect: strings.TrimPrefix(c.TN.Reflect(i), "udp://")})
	}
	n.cfg.Anchors[0].Relay = via.String()
	n.cfg.Tunnel.ListenPort = listenPort
	n.cfg.Endpoints.Discover, n.cfg.Endpoints.Loopback, n.cfg.Endpoints.Timeout = true, false, config.Duration(time.Second)
	n.cfg.Endpoints.Interval, n.cfg.Endpoints.Direct = config.Duration(2*time.Second), config.Duration(3*time.Minute)
	n.cfg.Filter.IdleTCPClosed = config.Duration(5 * time.Second)
	return n
}

func status(t *testing.T, n *node) control.Status {
	s, err := control.GetStatus(n.cfg.Control.Socket, time.Second)
	if err != nil {
		return control.Status{}
	}
	return s
}

type natSetup struct {
	c      *anchortest.Cluster
	gen    string
	via    netip.AddrPort
	enroll func(n *node, name, tag string)
}

func natStand(t *testing.T) *natSetup { return natStandTuned(t, nil) }

func natStandTuned(t *testing.T, tune func(*anchor.Testnet)) *natSetup {
	if os.Getuid() != 0 {
		t.Skip("needs root for network namespaces")
	}
	wan(t)
	c := anchortest.NewTunedOn(t, anchorBin, 4, wanHost, tune)
	c.WaitHeight(0, 3)
	ad := &admin{c: c, key: anchortest.Key(t, "admin")}
	area := must(op.NewArea(op.AreaItem{Path: path("t1"), Subtree: true}))
	grant := op.Op{Counter: 1, Kind: op.KindGrant}
	grant.Body.Grant = op.Grant{Subject: anchortest.Pub(&ad.key), Label: []byte("admin"),
		Caps: must(op.NewCaps(op.Cap{Action: op.ActEnroll, Area: area}, op.Cap{Action: op.ActRule, Area: area})), NodeLimit: 16, DeviceLimit: 16,
		FactLimit: 40, Term: c.Time + 30*params.Day}
	c.Submit(0, c.Sign(&grant, true, &ad.key))
	allow, _ := ad.draft(op.KindAssert, func(b *op.Body) {
		b.Assert = op.Assert{Fact: op.Fact{Kind: op.FactAllow, Source: op.Tag{Path: path("t1", "cli")}, Destination: op.Tag{Path: path("t1", "srv")},
			Ports: must(op.NewPortRanges(op.PortRange{Proto: op.ProtoTCP, Low: 22, High: 22})), Prefixes: must(op.NewPrefixes())}}
	})
	submit(c, allow.Append(nil))
	gen := writeGenesis(t, &c.G)
	via := startRelay(t, c, gen, wanHost)

	return &natSetup{c: c, gen: gen, via: via, enroll: func(n *node, name, tag string) {
		d := ad.draftEnroll(n, name, tag)
		b, err := control.Sign(n.cfg.Control.Socket, d.Append(nil), signWait)
		if err != nil {
			t.Fatal(err)
		}
		submit(c, b)
	}}
}

func TestNAT(t *testing.T) {
	st := natStand(t)
	c, gen, via, enroll := st.c, st.gen, st.via, st.enroll
	const (
		anyPath = iota
		direct
		relayed
		steady    = 40 * time.Second
		maxGap    = 10 * time.Second
		toPath    = 60 * time.Second
		peerAddrs = 2
		quick     = 10 * time.Second
		punched   = 5 * time.Second
		noBreak   = 2 * time.Second
	)
	for i, tc := range []struct {
		cli, srv nat
		open     bool
		path     int
	}{
		{fullCone, fullCone, false, direct},
		{portRestricted, portRestricted, false, direct},
		{symmetric, fullCone, false, direct},
		{portRestricted, symmetric, false, relayed},
		{symmetric, symmetric, false, relayed},
		{portRestricted, portRestricted, true, anyPath},
	} {
		name := tc.cli.String() + "-" + tc.srv.String()
		if tc.open {
			name += "-unfiltered"
		}
		t.Run(name, func(t *testing.T) {
			a, b := newSite(t, fmt.Sprintf("a%d", i), 2*i+1, tc.cli, tc.open), newSite(t, fmt.Sprintf("b%d", i), 2*i+2, tc.srv, tc.open)
			cli, srv := natNode(t, c, gen, via), natNode(t, c, gen, via)
			firstFlow := quick
			if tc.cli == portRestricted && tc.srv == portRestricted && !tc.open {
				firstFlow = punched
			}
			if tc.path != direct {
				firstFlow = (peerAddrs+1)*time.Duration(cli.cfg.Endpoints.Switch) + 8*time.Second
			}
			spawn(t, srv, "h"+b.name, "")
			cliChild := spawn(t, cli, "h"+a.name, srv.addr.String())
			within(t, 60*time.Second, "fresh", func() bool { return status(t, cli).Fresh && status(t, srv).Fresh })
			enroll(srv, fmt.Sprintf("srv%d", i), "srv")
			enroll(cli, fmt.Sprintf("cli%d", i), "cli")
			start := time.Now()
			t.Cleanup(func() {
				if t.Failed() {
					for _, r := range []string{"r" + a.name, "r" + b.name} {
						out, _ := exec.Command("ip", "netns", "exec", r, "conntrack", "-L", "-p", "udp").CombinedOutput()
						t.Logf("%s conntrack:\n%s", r, out)
					}
					t.Logf("client %+v\nserver %+v", status(t, cli), status(t, srv))
				}
				t.Logf("flow from the enrolment:%s", cliChild.timeline(start))
			})
			within(t, 120*time.Second, "flow", func() bool { return cliChild.reachedAfter(start) })
			first := cliChild.between(start, time.Now())[0].at.Sub(start)
			t.Logf("first flow %.1fs after the enrolment", first.Seconds())
			if first > firstFlow {
				t.Fatalf("first flow %.1fs after the enrolment, want at most %v", first.Seconds(), firstFlow)
			}
			within(t, toPath, "path", func() bool {
				s, _ := cliChild.latest()
				return status(t, cli).Symmetric == (tc.cli == symmetric) && (tc.path == anyPath || s.relayed == (tc.path == relayed))
			})
			from := time.Now()
			time.Sleep(steady)
			to := time.Now()
			if tc.path == direct {
				ss := cliChild.between(start, to)
				for i := 1; i < len(ss); i++ {
					if d := ss[i].at.Sub(ss[i-1].at); d > noBreak {
						t.Fatalf("the direct flow broke for %v at %.1fs after the enrolment", d.Round(100*time.Millisecond), ss[i-1].at.Sub(start).Seconds())
					}
				}
			}
			prev := from
			for _, s := range append(cliChild.between(from, to), sample{at: to, relayed: tc.path == relayed}) {
				if s.at.Sub(prev) > maxGap {
					t.Fatalf("no flow for %v from %.1fs after the path was reached", s.at.Sub(prev).Round(time.Second), prev.Sub(from).Seconds())
				}
				if tc.path != anyPath && s.relayed != (tc.path == relayed) {
					t.Fatalf("flow left the expected path at %.1fs after it was reached", s.at.Sub(from).Seconds())
				}
				prev = s.at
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
