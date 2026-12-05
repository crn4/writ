//go:build stand && linux

package anchor

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	cmtcfg "github.com/cometbft/cometbft/config"

	"github.com/crn4/writ/fresh"
	"github.com/crn4/writ/genesis"
	"github.com/crn4/writ/keyfile"
	"github.com/crn4/writ/sig"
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
		bin = filepath.Join(t.TempDir(), "writ")
		build := exec.Command("go", "build", "-o", bin, "github.com/crn4/writ/cmd/writ")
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

func (c *standCluster) trust(i int) (string, int64) {
	c.t.Helper()
	res, err := c.client(i).Block(context.Background(), nil)
	if err != nil {
		c.t.Fatal(err)
	}
	return fmt.Sprintf("%d:%x", res.Block.Height, res.BlockID.Hash), res.Block.Height
}

func (c *standCluster) initJoin(i int, gfile string, peers []int, trust string) (string, error) {
	c.t.Helper()
	n := c.nodes[i]
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(n.home)
	os.Remove(cfg.GenesisFile())
	var ps, pulse []string
	for _, j := range peers {
		ps, pulse = append(ps, c.nodes[j].peer()), append(pulse, c.nodes[j].url())
	}
	out, err := exec.Command(c.bin, "init", n.home, "-join", "-trust", trust, "-endpoint", n.at(n.ports[2]), "-genesis", gfile,
		"-peers", strings.Join(ps, ","), "-pulse-peers", strings.Join(pulse, ","),
		"-p2p", "tcp://"+n.at(n.ports[0]), "-rpc", fmt.Sprintf("tcp://127.0.0.1:%d", n.ports[1]),
		"-service", "tcp://"+n.at(n.ports[2]), "-reflect", "udp://"+n.at(n.ports[2])).CombinedOutput()
	return string(out), err
}

func (c *standCluster) join(i int, gfile string, peers []int, trust string) string {
	c.t.Helper()
	n := c.nodes[i]
	out, err := c.initJoin(i, gfile, peers, trust)
	if err != nil {
		c.t.Fatalf("init -join: %v\n%s", err, out)
	}
	var from int64
	if _, err := fmt.Sscanf(out[strings.Index(out, "started from a snapshot at height "):], "started from a snapshot at height %d", &from); err != nil || from < 2 {
		c.t.Fatalf("init -join did not start from a snapshot: %v\n%s", err, out)
	}
	c.t.Logf("node %d starts from the snapshot at height %d", i, from)
	if want := fmt.Sprintf("compared with %d other anchors", len(peers)-1); !strings.Contains(out, want) {
		c.t.Fatalf("init -join did not compare the validator sets with every other anchor (%s):\n%s", want, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	at := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "writ anchor add ") })
	spec, ok := "", at >= 0
	if ok {
		spec = strings.TrimPrefix(lines[at], "writ anchor add ")
	}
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
	tb, at := c.trust(a)
	start := time.Now()
	specB := c.join(b, gfile, []int{a}, tb)
	c.start(b)
	c.listening(b, 30*time.Second)
	c.kill(b)
	c.start(b)
	c.listening(b, 30*time.Second)
	if h := c.height(b); h >= at {
		t.Fatalf("the newcomer synced to %d, the trusted height %d, before its introduction", h, at)
	}
	cli.run("anchor", "add", specB, "-key", "owner", "-wait", "2m")
	top := c.height(a)
	c.waitHeight(a, top+5, 30*time.Second)
	c.waitHeight(b, top+5, 30*time.Second)
	t.Logf("the newcomer from its init to 5 blocks past the head: %v", time.Since(start))
	if nb, err := LoadNodeConfig(c.nodes[b].home); err != nil || len(nb.Peers) != 1 || len(nb.PulsePeers) != 1 {
		t.Fatalf("a newcomer beside a genesis anchor without an address must keep its lists: %v %+v", err, nb)
	}
	td, _ := c.trust(a)
	specD := c.join(d, gfile, []int{a, b}, td)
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

func TestJoinFromSnapshotRefusals(t *testing.T) {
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
	cfgA, cfgD := cmtcfg.DefaultConfig(), cmtcfg.DefaultConfig()
	cfgA.SetRoot(c.nodes[a].home)
	cfgD.SetRoot(c.nodes[d].home)
	key, err := os.ReadFile(cfgA.PrivValidatorKeyFile())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgD.PrivValidatorKeyFile(), key, 0o600); err != nil {
		t.Fatal(err)
	}
	trust, _ := c.trust(a)
	out, err := c.initJoin(d, gfile, []int{a}, trust)
	if err == nil || !strings.Contains(out, "never restored from its keys") {
		t.Fatalf("init -join with the keys of an anchor of the set: %v\n%s", err, out)
	}
	for _, f := range []string{filepath.Join(c.nodes[d].home, NodeFile), cfgD.GenesisFile(), filepath.Join(c.nodes[d].home, "writ")} {
		if _, err := os.Lstat(f); err == nil {
			t.Fatalf("a refused init -join left %s", f)
		}
	}
	data, err := os.ReadDir(filepath.Dir(cfgD.PrivValidatorStateFile()))
	if err != nil || len(data) != 1 {
		t.Fatalf("a refused init -join left data: %v %v", data, err)
	}
	good, top := c.trust(a)
	last := strings.IndexByte("0123456789abcdef", good[len(good)-1])
	forged := good[:len(good)-1] + string("0123456789abcdef"[(last+1)%16])
	hash := good[strings.IndexByte(good, ':')+1:]
	for _, r := range []struct {
		name, trust, says string
	}{
		{"another hash at the trusted height", forged, "another hash"},
		{"a trusted height above the head", fmt.Sprintf("%d:%s", top+1000, hash), "above the head"},
	} {
		out, err := c.initJoin(b, gfile, []int{a}, r.trust)
		if err == nil || !strings.Contains(out, r.says) {
			t.Fatalf("init -join, %s: %v\n%s", r.name, err, out)
		}
		if _, err := os.Lstat(filepath.Join(c.nodes[b].home, NodeFile)); err == nil {
			t.Fatalf("init -join, %s, left node.json", r.name)
		}
	}
	c.join(b, gfile, []int{a}, good)
}

func TestJoinedAnchorOfAnAddressedNetworkKeepsNoLists(t *testing.T) {
	const a, b, cc, d = 0, 1, 2, 3
	c := newStand(t, 4, 4)
	for i := range 4 {
		c.place(i, i, 26656)
	}
	g := c.genesisAt(1, a, b, cc)
	gb, err := genesis.Marshal(&g)
	if err != nil {
		t.Fatal(err)
	}
	gfile := filepath.Join(t.TempDir(), "writ-genesis.json")
	if err := os.WriteFile(gfile, gb, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{a, b, cc} {
		c.configure(i, nil, nil)
	}
	c.start(a, b, cc)
	c.waitHeight(a, 8, 60*time.Second)
	cli := newRootCLI(t, c)
	cfg := cmtcfg.DefaultConfig()
	cfg.SetRoot(c.nodes[a].home)
	cli.run("chain", "init", "-genesis", cfg.GenesisFile(), "-rpc", c.nodes[a].url())
	td, _ := c.trust(a)
	out, err := c.initJoin(d, gfile, []int{a}, td)
	if err != nil {
		t.Fatalf("init -join: %v\n%s", err, out)
	}
	if !strings.Contains(out, "compared with 2 other anchors") || !strings.Contains(out, "served the join only") {
		t.Fatalf("init -join on a network whose anchors all have an address:\n%s", out)
	}
	nc, err := LoadNodeConfig(c.nodes[d].home)
	if err != nil {
		t.Fatal(err)
	}
	if len(nc.Peers) != 0 || len(nc.PulsePeers) != 0 {
		t.Fatalf("node.json keeps the join lists: %q %q", nc.Peers, nc.PulsePeers)
	}
	nc.RPC = "tcp://" + c.nodes[d].at(c.nodes[d].ports[1])
	nc.CommitTimeoutMS, nc.App.RenewalSeconds, nc.RedialSeconds = 300, 1, standRedial
	nc.RPCMethods = append(nc.RPCMethods, "abci_query")
	if err := SaveNodeConfig(c.nodes[d].home, &nc); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	at := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "writ anchor add ") })
	spec, ok := "", at >= 0
	if ok {
		spec = strings.TrimPrefix(lines[at], "writ anchor add ")
	}
	if !ok {
		t.Fatalf("init -join printed %q", out)
	}
	pk, err := c.nodes[d].anchor.Freshness.PubKey()
	if err != nil {
		t.Fatal(err)
	}
	dk, err := sig.ParsePublicKey(pk.Alg, pk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	c.set = append(c.set, fresh.Anchor{ID: pk.ID(), Key: dk})
	c.start(d)
	c.listening(d, 30*time.Second)
	if added := cli.run("anchor", "add", spec, "-key", "owner", "-wait", "2m"); !strings.Contains(added, "added in block") {
		t.Fatalf("add:\n%s", added)
	}
	top := c.height(a)
	c.waitHeight(d, top+3, 30*time.Second)
	cli.run("anchor", "remove", strings.Split(c.nodes[a].anchor.Validator, ":")[0], "-key", "owner")
	c.exited(a, 30*time.Second)
	top = c.height(b)
	c.waitHeight(d, top+2, 30*time.Second)
	if addr, id := c.admits(d, a); addr || id {
		t.Fatalf("the joined anchor still admits the removed one: address %v, ID %v", addr, id)
	}
	st, err := os.Stat(filepath.Join(c.nodes[d].home, "anchor.log"))
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * tick)
	lg, err := os.ReadFile(filepath.Join(c.nodes[d].home, "anchor.log"))
	if err != nil {
		t.Fatal(err)
	}
	if after := string(lg[st.Size():]); strings.Contains(after, c.nodes[a].ip.String()) {
		t.Fatalf("the joined anchor logs the removed one's address %s (CometBFT redials it as a persistent peer):\n%s", c.nodes[a].ip, tail(after, 30))
	}
	c.waitFresh(30*time.Second, b, cc, d)
}
