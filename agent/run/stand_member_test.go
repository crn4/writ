//go:build stand && linux

package run

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/crn4/writ/agent/config"
	"github.com/crn4/writ/dataplane"
	"github.com/crn4/writ/delegation"
	"github.com/crn4/writ/intro"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/op"
)

const (
	memberWan  = "198.51.100.23"
	memberNS   = "hp"
	cutNS      = "hq"
	cutWan     = "198.51.100.24"
	memberPort = "8022"
	otherPort  = "8080"
)

func hello(to string) int {
	at, err := netip.ParseAddrPort(to)
	if err != nil {
		return 2
	}
	u, err := net.ListenUDP("udp", nil)
	if err != nil {
		return 2
	}
	defer u.Close()
	var n intro.Nonce
	var id op.KeyID
	rand.Read(n[:])
	rand.Read(id[:])
	msg := intro.AppendHello(nil, &n, &id)
	buf := make([]byte, 1024)
	for range 4 {
		u.WriteToUDPAddrPort(msg, at)
		u.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		if k, _, err := u.ReadFromUDPAddrPort(buf); err == nil && intro.Kind(buf[:k]) == intro.Cookie {
			return 0
		}
	}
	return 1
}

func (s *standNode) logs(parts ...string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.lines, func(l string) bool {
		for _, p := range parts {
			if !strings.Contains(l, p) {
				return false
			}
		}
		return true
	})
}

func (s *standNode) count(parts ...string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, l := range s.lines {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(l, p)
		}
		if ok {
			n++
		}
	}
	return n
}

type cliHome struct {
	t    *testing.T
	bin  string
	home string
	pass string
}

func newCLIHome(t *testing.T, bin string, ad *admin) *cliHome {
	home := t.TempDir()
	h := &cliHome{t: t, bin: bin, home: home, pass: filepath.Join(home, "pass")}
	kdf := keyfile.KDF{Time: 1, MemoryKiB: 8 << 10, Threads: 1}
	if err := os.WriteFile(filepath.Join(home, "config.json"),
		fmt.Appendf(nil, `{"kdf":{"time":%d,"memory_kib":%d,"threads":%d}}`, kdf.Time, kdf.MemoryKiB, kdf.Threads), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.pass, []byte("stand"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	b, err := keyfile.Seal(&ad.key, []byte("stand"), kdf, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := keyfile.Write(filepath.Join(home, "keys", "admin.key"), b); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *cliHome) run(args ...string) string {
	h.t.Helper()
	c := exec.Command(h.bin, args...)
	c.Env = append(os.Environ(), "WRIT_HOME="+h.home, "WRIT_PASSPHRASE_FILE="+h.pass)
	out, err := c.CombinedOutput()
	h.t.Logf("writ %s:\n%s", strings.Join(args, " "), out)
	if err != nil {
		h.t.Fatalf("writ %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

var queuedDraft = regexp.MustCompile(`queued (\S+)`)

func (h *cliHome) op(args string, signers ...string) string {
	h.t.Helper()
	m := queuedDraft.FindStringSubmatch(h.run(append([]string{"op"}, strings.Fields(args)...)...))
	if m == nil {
		h.t.Fatalf("op %s: nothing queued", args)
	}
	for _, k := range signers {
		h.run("sign", m[1], "-key", k)
	}
	return m[1]
}

func (h *cliHome) submit(want ...string) {
	h.t.Helper()
	out := h.run("chain", "submit")
	for _, w := range want {
		if !strings.Contains(out, w+" applied") {
			h.t.Fatalf("submit: want %s applied:\n%s", w, out)
		}
	}
}

type memberJob struct {
	t     *testing.T
	name  string
	ns    string
	dir   string
	cfg   *standNode
	d     delegation.Delegation
	addr  netip.Addr
	cmd   *exec.Cmd
	done  chan error
	ended chan struct{}
	mu    sync.Mutex
	lines []string
}

func (m *memberJob) id() string {
	id := m.d.Member.ID()
	return hex.EncodeToString(id[:])
}

func (m *memberJob) start(t *testing.T, bin string) {
	m.cmd = exec.Command("ip", "netns", "exec", m.ns, bin, "member", "run", "-dir", m.dir, "-config", m.cfg.path)
	pr, pw := io.Pipe()
	m.cmd.Stdout, m.cmd.Stderr = pw, pw
	go func() {
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			t.Logf("%s: %s", m.name, sc.Text())
			m.mu.Lock()
			m.lines = append(m.lines, sc.Text())
			m.mu.Unlock()
		}
	}()
	if err := m.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	m.done, m.ended = make(chan error, 1), make(chan struct{})
	cmd, done, ended := m.cmd, m.done, m.ended
	go func() {
		err := cmd.Wait()
		close(ended)
		done <- err
		pw.Close()
	}()
	t.Cleanup(func() {
		select {
		case <-ended:
			return
		default:
		}
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
		}
	})
}

func (m *memberJob) stop(t *testing.T) error {
	m.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-m.done:
		return err
	case <-time.After(15 * time.Second):
		m.cmd.Process.Kill()
		t.Fatalf("%s did not stop on SIGTERM", m.name)
	}
	return nil
}

func (m *memberJob) exited() bool {
	select {
	case err := <-m.done:
		m.done <- err
		return true
	default:
		return false
	}
}

func memberNet(t *testing.T, ns, wan string) {
	netns(t, ns)
	run(t, "ip", "link", "add", "w"+ns, "type", "veth", "peer", "name", "b"+ns)
	t.Cleanup(func() { exec.Command("ip", "link", "del", "b"+ns).Run() })
	run(t, "ip", "link", "set", "w"+ns, "netns", ns)
	run(t, inNS(ns, "ip", "link", "set", "w"+ns, "up")...)
	run(t, "ip", "link", "set", "b"+ns, "master", "wan0", "up")
	addr(t, ns, "w"+ns, wan+"/24")
	addr(t, ns, "w"+ns, "2001:db8:ff::"+wan[strings.LastIndex(wan, ".")+1:]+"/64")
	run(t, inNS(ns, "ip", "route", "add", "default", "via", standWan)...)
	run(t, inNS(ns, "ip", "-6", "route", "add", "default", "via", "2001:db8:ff::1")...)
}

var memberLine = regexp.MustCompile(`(?m)^member (\S+)\nwireguard (\S+)$`)

func TestStandPoolMember(t *testing.T) {
	writ := os.Getenv("WRIT_BIN")
	if writ == "" {
		t.Skip("WRIT_BIN names the writ binary")
	}
	sd := newStand(t, func(gw, _ *standNode) { gw.cfg.Pool.Idle = config.Duration(3 * time.Minute) })
	c, bin, gw, cli := sd.c, sd.bin, sd.gw, sd.cli
	memberNet(t, memberNS, memberWan)
	memberNet(t, cutNS, cutWan)
	u, err := user.Lookup(standUser)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.Atoi(u.Uid)

	h := newCLIHome(t, writ, sd.ad)
	h.run("key", "new", "ci")
	rpc := []string{c.URL(1), c.URL(2), c.URL(3)}
	h.run("chain", "init", "-genesis", filepath.Join(c.TN.Home(0), "config", "genesis.json"), "-rpc", strings.Join(rpc, ","))
	h.run("chain", "sync")
	poolOp := h.op("pool -key ci -as admin -era root:1 -owner t1 -tags t1/ci -members 2", "admin", "ci")
	allowOp := h.op("allow -as admin -era root:1 -from t1/ci -to t1/gw -ports tcp:"+memberPort, "admin")
	h.submit(poolOp, allowOp)
	if out := h.run("pool", "list"); !strings.Contains(out, "tags t1/ci members 2") {
		t.Fatalf("pool list:\n%s", out)
	}

	for _, s := range [][2]string{{"hg", memberPort}, {"hg", otherPort}, {"hc", memberPort}} {
		background(t, helper(s[0], "serve", "tcp", "[::]:"+s[1]))
	}
	gwAt := func(port string) string { return "[" + gw.addr.String() + "]:" + port }
	cliAt := "[" + cli.addr.String() + "]:" + memberPort
	settle := func() {
		top := int64(c.Height(0)) + 1
		c.WaitHeight(0, top)
		within(t, 30*time.Second, "both agents at the chain's height", func() bool {
			return int64(gw.status().Height) >= top && int64(cli.status().Height) >= top
		})
	}
	settle()
	within(t, 30*time.Second, "servers up", func() bool {
		return reaches("hg", "tcp", gwAt(memberPort), 16) && reaches("hg", "tcp", gwAt(otherPort), 16) && reaches("hc", "tcp", cliAt, 16)
	})
	gwWG := fmt.Sprintf("%s:%d", gwWan, gw.cfg.Tunnel.ListenPort)
	cliWG := fmt.Sprintf("%s:%d", cliWan, cli.cfg.Tunnel.ListenPort)
	if helper(memberNS, "hello", gwWG).Run() != nil {
		t.Fatal("the linked node did not answer a hello")
	}
	if helper(memberNS, "hello", cliWG).Run() == nil {
		t.Fatal("a node no rule links to a pool answered a hello")
	}

	memberConfig := func(name string) *standNode {
		n := newStandNode(t, c, sd.gen, memberNS, "m-"+name, memberWan, uid)
		n.cfg.Tunnel.Interface = "wm" + name
		n.cfg.Endpoints.Advertise = nil
		n.cfg.Member.Retry, n.cfg.Member.RetryMax = config.Duration(500*time.Millisecond), config.Duration(3*time.Second)
		n.cfg.Member.Directory, n.cfg.Member.Timeout = config.Duration(3*time.Second), config.Duration(2*time.Second)
		n.cfg.Tunnel.Keepalive = config.Duration(2 * time.Second)
		n.write(t)
		return n
	}
	delegate := func(name, life, dir string) {
		out, err := exec.Command("ip", "netns", "exec", memberNS, bin, "member", "init", "-dir", dir).CombinedOutput()
		k := memberLine.FindStringSubmatch(string(out))
		if err != nil || k == nil {
			t.Fatalf("member init: %v\n%s", err, out)
		}
		h.run("pool", "delegate", "ci", "-member", k[1], "-wg", k[2], "-for", life, "-label", "stand-"+name, "-out", filepath.Join(dir, "delegation"))
	}
	job := func(name, life string) *memberJob {
		dir := filepath.Join(t.TempDir(), name)
		delegate(name, life, dir)
		deleg := filepath.Join(dir, "delegation")
		for _, p := range []string{dir, filepath.Join(dir, "member.key"), deleg} {
			chown(t, p, uid)
		}
		m := &memberJob{t: t, name: name, ns: memberNS, dir: dir, cfg: memberConfig(name)}
		if err := m.d.Decode(must(os.ReadFile(deleg))); err != nil {
			t.Fatal(err)
		}
		m.addr = netip.AddrFrom16(dataplane.MemberAddress(c.G.Params.NetworkPrefix, m.d.Pool.Bytes, m.d.Member.Bytes))
		return m
	}

	rootDir := filepath.Join(t.TempDir(), "rootowned")
	delegate("rootowned", "10m", rootDir)
	for _, p := range []string{rootDir, filepath.Join(rootDir, "member.key"), filepath.Join(rootDir, "delegation")} {
		fi, _ := os.Stat(p)
		st := fi.Sys().(*syscall.Stat_t)
		t.Logf("root-owned case: %s mode %v uid %d", p, fi.Mode(), st.Uid)
	}
	ro := &memberJob{t: t, name: "rootowned", ns: memberNS, dir: rootDir, cfg: memberConfig("rootowned")}
	ro.start(t, bin)
	select {
	case err := <-ro.done:
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 {
			t.Fatalf("root-owned member dir: member run ended with %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("root-owned member dir: member run did not refuse")
	}
	ro.mu.Lock()
	out := strings.Join(ro.lines, "\n")
	ro.mu.Unlock()
	want := "member dir " + rootDir + " is owned by user root with mode 0700, not owned by writ alone: chown -R writ " + rootDir + " && chmod -R go-w " + rootDir
	if !strings.Contains(out, want) {
		t.Fatalf("root-owned member dir: want %q in\n%s", want, out)
	}
	if links := string(must(exec.Command("ip", "netns", "exec", memberNS, "ip", "-o", "link", "show").CombinedOutput())); strings.Contains(links, "wmrootowned") {
		t.Fatalf("the refused member left its tunnel:\n%s", links)
	}

	a := job("a", "10m")
	a.start(t, bin)
	within(t, 90*time.Second, "the member's allowed port on the linked node", func() bool { return reaches(memberNS, "tcp", gwAt(memberPort), 16) })
	if !gw.logs("pool member accepted", a.id(), "stand-a") {
		t.Fatal("the node did not log the member")
	}
	if out, err := exec.Command("ip", "netns", "exec", "hg", "nft", "list", "table", "inet", "writ").CombinedOutput(); err != nil {
		t.Fatalf("the linked node has no nftables table while it serves the member: %v\n%s", err, out)
	}
	if got := routeGet(memberNS, gw.addr.String()); !strings.Contains(got, "dev "+a.cfg.cfg.Tunnel.Interface) {
		t.Fatalf("the member does not route the node through its tunnel: %s", got)
	}
	for _, x := range []struct {
		what  string
		check func() bool
	}{
		{"the member reached a port its pool is not allowed", func() bool { return reaches(memberNS, "tcp", gwAt(otherPort), 16) }},
		{"the member reached a node no rule links to its pool", func() bool { return reaches(memberNS, "tcp", cliAt, 16) }},
		{"the unlinked node answered a hello", func() bool { return helper(memberNS, "hello", cliWG).Run() == nil }},
	} {
		if x.check() {
			t.Error(x.what)
		}
	}
	background(t, helper(memberNS, "serve", "tcp", "[::]:"+memberPort))
	maddr := "[" + a.addr.String() + "]:" + memberPort
	within(t, 10*time.Second, "the member's own server", func() bool { return reaches(memberNS, "tcp", maddr, 16) })
	if reaches("hg", "tcp", maddr, 16) {
		t.Error("the linked node opened a flow to the member")
	}
	if reaches("hc", "tcp", maddr, 16) {
		t.Error("the unlinked node opened a flow to the member")
	}

	flow := holdFlow(t, memberNS, gwAt(memberPort))
	within(t, 10*time.Second, "a held flow from the member", flow.alive)
	if err := a.stop(t); err != nil {
		t.Errorf("the member stopped with %v", err)
	}
	within(t, 10*time.Second, "the node removes the member that left", func() bool {
		return gw.logs("pool member removed", a.id(), "reason=left")
	})
	within(t, 10*time.Second, "the held flow ends with the member", flow.gone)

	again := &memberJob{t: t, name: "again", ns: memberNS, dir: a.dir, d: a.d, addr: a.addr, cfg: memberConfig("again")}
	again.start(t, bin)
	for start := time.Now(); time.Since(start) < 30*time.Second; time.Sleep(time.Second) {
		if reaches(memberNS, "tcp", gwAt(memberPort), 16) {
			t.Fatal("a member that left was admitted again with its delegation")
		}
	}
	if n := gw.count("pool member accepted", a.id()); n != 1 {
		t.Fatalf("the node accepted the member %d times", n)
	}
	again.stop(t)

	b := job("b", "10m")
	b.start(t, bin)
	within(t, 90*time.Second, "a new member after one left", func() bool { return reaches(memberNS, "tcp", gwAt(memberPort), 16) })
	if reaches(memberNS, "tcp", gwAt(otherPort), 16) {
		t.Error("the second member reached a port its pool is not allowed")
	}
	b.stop(t)
	within(t, 10*time.Second, "the second member removed", func() bool { return gw.logs("pool member removed", b.id(), "reason=left") })

	short := job("short", "2m")
	short.start(t, bin)
	within(t, 90*time.Second, "the short member's flow", func() bool { return reaches(memberNS, "tcp", gwAt(memberPort), 16) })
	end := time.Unix(int64(short.d.NotAfter), 0)
	within(t, time.Until(end)+30*time.Second, "the short member exits at its NotAfter", short.exited)
	if lead := networkLead(short.cfg); time.Now().Before(end.Add(-lead)) {
		t.Fatalf("the short member exited more than %v before its NotAfter", lead)
	}
	if err := <-short.done; err != nil {
		t.Errorf("the short member exited with %v", err)
	}
	within(t, 30*time.Second, "the node removes the expired member", func() bool { return gw.logs("pool member removed", short.id()) })
	if reaches(memberNS, "tcp", gwAt(memberPort), 16) {
		t.Fatal("the member's namespace still reaches the node after the member expired")
	}

	killS := job("kills", "2m")
	killL := job("killl", "10m")
	killL.ns = cutNS
	killS.start(t, bin)
	killL.start(t, bin)
	within(t, 90*time.Second, "both members to be killed admitted", func() bool {
		return reaches(memberNS, "tcp", gwAt(memberPort), 16) && reaches(cutNS, "tcp", gwAt(memberPort), 16) &&
			gw.logs("pool member accepted", killS.id()) && gw.logs("pool member accepted", killL.id())
	})
	for _, m := range []*memberJob{killS, killL} {
		if out, err := exec.Command("pkill", "-KILL", "-f", m.dir).CombinedOutput(); err != nil {
			t.Fatalf("pkill %s: %v %s", m.name, err, out)
		}
	}
	killed := time.Now()
	run(t, inNS(cutNS, "ip", "link", "set", "w"+cutNS, "down")...)
	within(t, 10*time.Second, "the killed members' processes gone", func() bool {
		return killS.exited() && killL.exited() && exec.Command("pgrep", "-f", "member-child").Run() != nil
	})
	endS := time.Unix(int64(killS.d.NotAfter), 0)
	within(t, time.Until(endS)+30*time.Second, "the node removes the killed short member at NotAfter", func() bool {
		return gw.logs("pool member removed", killS.id())
	})
	t.Logf("killed short member removed %v after its NotAfter (killed at %v)", time.Since(endS).Round(time.Second), killed.Format(time.TimeOnly))
	if !gw.logs("pool member removed", killS.id(), "reason=expired") {
		t.Errorf("the killed short member was removed for another reason")
	}
	if lead := networkLead(gw); time.Now().Before(endS.Add(-lead)) {
		t.Errorf("the killed short member was removed more than %v before its NotAfter", lead)
	}
	within(t, time.Until(killed.Add(5*time.Minute)), "the node removes the killed long member by idle", func() bool {
		return gw.logs("pool member removed", killL.id())
	})
	t.Logf("killed long member removed %v after the kill", time.Since(killed).Round(time.Second))
	if !gw.logs("pool member removed", killL.id(), "reason=idle") {
		t.Errorf("the killed long member was removed for another reason")
	}
	if time.Since(killed) < 3*time.Minute-10*time.Second {
		t.Errorf("the killed long member was removed before pool.idle")
	}
}

func networkLead(n *standNode) time.Duration {
	return time.Second + time.Duration(n.cfg.Freshness.Timeout)
}
