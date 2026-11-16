//go:build stand && linux

package anchor

import (
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"

	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/keyfile"
)

type rootCLI struct {
	t    *testing.T
	bin  string
	home string
	pass string
}

func newRootCLI(t *testing.T, c *standCluster) *rootCLI {
	t.Helper()
	bin := os.Getenv("WRIT_BIN")
	if bin == "" {
		bin = filepath.Join(t.TempDir(), "writ-rules1")
		build := exec.Command("go", "build", "-tags", "rules1", "-o", bin, "./cmd/writ")
		build.Dir = filepath.Join("..", "agent")
		build.Stdout, build.Stderr = os.Stderr, os.Stderr
		if err := build.Run(); err != nil {
			t.Fatal(err)
		}
	}
	r := &rootCLI{t: t, bin: bin, home: t.TempDir()}
	r.pass = filepath.Join(r.home, "pass")
	if err := os.WriteFile(r.pass, []byte("pw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := keyfile.Seal(&c.w.root, []byte("pw"), keyfile.KDF{Time: 1, MemoryKiB: 8 << 10, Threads: 1}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(r.home, "keys"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := keyfile.Write(filepath.Join(r.home, "keys", "owner.key"), b); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rootCLI) run(args ...string) string {
	r.t.Helper()
	cmd := exec.Command(r.bin, args...)
	cmd.Env = append(os.Environ(), "WRIT_HOME="+r.home, "WRIT_PASSPHRASE_FILE="+r.pass)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("writ %q: %v\n%s", args, err, out)
	}
	r.t.Logf("writ %s:\n%s", args[0]+" "+args[1], out)
	return string(out)
}

func (c *standCluster) join(i int, gfile string, peers []int) string {
	c.t.Helper()
	n := c.nodes[i]
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(n.home)
	os.Remove(cfg.GenesisFile())
	var ps, pulse []string
	for _, j := range peers {
		ps, pulse = append(ps, c.nodes[j].peer()), append(pulse, c.nodes[j].url())
	}
	out, err := exec.Command(c.bin, "init", n.home, "-join", "-endpoint", n.at(n.ports[2]), "-genesis", gfile,
		"-peers", strings.Join(ps, ","), "-pulse-peers", strings.Join(pulse, ","),
		"-p2p", "tcp://"+n.at(n.ports[0]), "-rpc", fmt.Sprintf("tcp://127.0.0.1:%d", n.ports[1]),
		"-service", "tcp://"+n.at(n.ports[2]), "-reflect", "udp://"+n.at(n.ports[2])).CombinedOutput()
	if err != nil {
		c.t.Fatalf("init -join: %v\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	spec, ok := strings.CutPrefix(lines[len(lines)-1], "writ anchor add ")
	if !ok {
		c.t.Fatalf("init -join printed %q", out)
	}
	nc, err := LoadNodeConfig(n.home)
	if err != nil {
		c.t.Fatal(err)
	}
	nc.RPC = "tcp://" + n.at(n.ports[1])
	nc.CommitTimeoutMS, nc.App.RenewalSeconds, nc.RedialSeconds = 300, 1, standRedial
	if err := SaveNodeConfig(n.home, &nc); err != nil {
		c.t.Fatal(err)
	}
	return spec
}

func (c *standCluster) listening(i int, within time.Duration) {
	c.t.Helper()
	n := c.nodes[i]
	deadline := time.Now().Add(within)
	for {
		conn, err := net.DialTimeout("tcp", n.at(n.ports[2]), time.Second)
		if err == nil {
			conn.Close()
			return
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("node %d serves nothing after %v: %v", i, within, err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (c *standCluster) exited(i int, within time.Duration) {
	c.t.Helper()
	done := make(chan error, 1)
	go func() { done <- c.nodes[i].proc.Wait() }()
	select {
	case err := <-done:
		c.nodes[i].proc = nil
		if err != nil {
			c.t.Fatalf("node %d exited with %v", i, err)
		}
	case <-time.After(within):
		c.t.Fatalf("node %d still runs %v after its removal", i, within)
	}
}

func TestAnchorAddAndRemoveByTheCLI(t *testing.T) {
	const a, b, d = 0, 1, 2
	c := newStand(t, 3, 3)
	for i := range 3 {
		c.place(i, i, 26656)
	}
	g := c.genesis(a)
	gb, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	gfile := filepath.Join(t.TempDir(), "writ-genesis.json")
	if err := os.WriteFile(gfile, gb, 0o644); err != nil {
		t.Fatal(err)
	}
	c.configure(a, nil, nil)
	c.start(a)
	c.waitHeight(a, 2, 60*time.Second)
	c.upgrade(a)
	cli := newRootCLI(t, c)
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(c.nodes[a].home)
	cli.run("chain", "init", "-genesis", cfg.GenesisFile(), "-rpc", c.nodes[a].url())
	specB := c.join(b, gfile, []int{a})
	c.start(b)
	c.listening(b, 30*time.Second)
	if h := c.height(b); h > 0 {
		t.Fatalf("the newcomer synced to %d before its introduction", h)
	}
	cli.run("anchor", "add", specB, "-key", "owner", "-wait", "2m")
	top := c.height(a)
	c.waitHeight(a, top+5, 30*time.Second)
	c.waitHeight(b, top+5, 30*time.Second)
	specD := c.join(d, gfile, []int{a, b})
	c.start(d)
	c.listening(d, 30*time.Second)
	out := cli.run("anchor", "add", specD, "-key", "owner", "-wait", "2m")
	if !strings.Contains(out, "added in block") {
		t.Fatalf("add:\n%s", out)
	}
	top = c.height(a)
	for _, i := range []int{a, b, d} {
		c.waitHeight(i, top+5, 30*time.Second)
	}
	list := cli.run("anchor", "list")
	if strings.Count(list, "\nanchor ") != 3 || strings.Count(list, "mature from") != 2 {
		t.Fatalf("list:\n%s", list)
	}
	vd := strings.Split(specD, ":")[0]
	cli.run("anchor", "remove", vd, "-key", "owner")
	c.exited(d, 30*time.Second)
	top = c.height(a)
	c.waitHeight(a, top+5, 30*time.Second)
	c.waitHeight(b, top+5, 30*time.Second)
	if _, err := os.Stat(filepath.Join(c.nodes[d].home, RemovedFile)); err != nil {
		t.Fatalf("the removed anchor left no marker: %v", err)
	}
	cmd := exec.Command(cli.bin, "anchor", "remove", strings.Split(c.nodes[a].anchor.Validator, ":")[0], "-key", "owner")
	cmd.Env = append(os.Environ(), "WRIT_HOME="+cli.home, "WRIT_PASSPHRASE_FILE="+cli.pass)
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "no mature anchor") {
		t.Fatalf("removing the only mature anchor: %v\n%s", err, out)
	}
}
